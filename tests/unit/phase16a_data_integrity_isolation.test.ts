/**
 * PHASE 16A — Data Integrity, Security & Environment Isolation Contracts.
 *
 * Regression proofs for all P0 and scoped P1 fixes:
 *   1. ISO-8601 UTC timestamps (`strftime('%Y-%m-%dT%H:%M:%SZ', 'now')`) & SQLite diff guards;
 *   2. Canonical CVE row ID (`canonicalCveRowId`) & ingest `.bind()` parameter alignment;
 *   3. Upstream NVD/CVE.org/OSV parser hygiene, monotonic KEV preservation, CTI field guards;
 *   4. Source-fabric fail-closed bearer token & API quarantine of `SYNTHETIC_UNVERIFIED` rows;
 *   5. Environment isolation across Wrangler configs, workflows, and CI gates.
 */
import { afterEach, describe, expect, it, mock } from 'bun:test';
import { Database } from 'bun:sqlite';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

mock.module('cloudflare:workers', () => ({
  WorkerEntrypoint: class {
    ctx: any;
    env: any;
    constructor(ctx: any, env: any) {
      this.ctx = ctx;
      this.env = env;
    }
  },
  WorkflowEntrypoint: class {
    ctx: any;
    env: any;
    constructor(ctx: any, env: any) {
      this.ctx = ctx;
      this.env = env;
    }
  },
}));

import {
  canonicalCveRowId,
  persistNormalizedPreview,
  PREVIEW_VULNERABILITY_DATABASE_ID,
  PREVIEW_VULNERABILITY_DATABASE_NAME,
} from '../../packages/intelligence/src/sources/persistence';
import { KEV_UPSERT_SQL, runCisaKevBackfill } from '../../workers/ingest/src/cisaKevBackfill';
import {
  extractAffectedFallback,
  extractNvdCves,
  runAuthoritativeVulnIngest,
} from '../../workers/ingest/src/authoritativeVulnIngest';
import { enrichOneCve, mergeEnrichment, parseCveOrgRecord } from '../../workers/ingest/src/ctiEnrichment';
import sourceFabricWorker, { isAuthorizedPipelineRequest } from '../../workers/source-fabric/src/index';
const { default: apiWorker } = await import('../../workers/api/src/index');
import { checkEnvIsolation } from '../../tools/check-env-isolation.mjs';

const REPO_ROOT = path.resolve(import.meta.dir, '../..');
const readRepo = (rel: string) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** Minimal in-memory SQLite wrapper implementing D1 prepare/bind/run/first/all/batch + real meta.changes. */
function createSqliteD1() {
  const sqlite = new Database(':memory:');
  sqlite.exec(`
    CREATE TABLE sources (
      id TEXT PRIMARY KEY,
      display_name TEXT,
      source_type TEXT,
      language TEXT,
      region TEXT,
      trust_score REAL,
      priority TEXT,
      status TEXT,
      enabled INTEGER,
      created_at TEXT,
      updated_at TEXT
    );
    CREATE TABLE canonical_vulnerabilities (
      vulnerability_id TEXT PRIMARY KEY,
      cve_id TEXT,
      aliases_json TEXT,
      products_json TEXT,
      affected_versions_json TEXT,
      fixed_versions_json TEXT,
      canonical_json TEXT,
      updated_at TEXT
    );
    CREATE TABLE vulnerability_source_records (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source_id TEXT NOT NULL,
      source_record_id TEXT NOT NULL,
      source_url TEXT,
      raw_payload TEXT,
      content_hash TEXT,
      fetched_at TEXT,
      parser_version TEXT,
      ingestion_status TEXT,
      UNIQUE(source_id, source_record_id)
    );
    CREATE TABLE vulnerabilities (
      id TEXT PRIMARY KEY,
      cve_id TEXT NOT NULL UNIQUE,
      title TEXT,
      description TEXT,
      severity TEXT,
      cvss_score REAL,
      cvss_vector TEXT,
      epss_score REAL,
      epss_percentile REAL,
      previous_epss REAL,
      epss_delta REAL,
      is_exploited_in_wild INTEGER DEFAULT 0,
      affected_vendor TEXT,
      affected_product TEXT,
      patch_url TEXT,
      published_at TEXT,
      modified_at TEXT,
      provenance_state TEXT DEFAULT 'UNVERIFIED',
      provenance_source TEXT,
      provenance_updated_at TEXT,
      affected_versions_json TEXT,
      fixed_versions_json TEXT,
      kev_due_date TEXT,
      kev_date_added TEXT,
      known_ransomware_campaign_use TEXT,
      vuln_status TEXT,
      cwe_ids_json TEXT,
      references_json TEXT,
      cvss_source_provider TEXT,
      cvss_source_type TEXT,
      ssvc_json TEXT,
      public_poc_status TEXT,
      poc_validation TEXT,
      poc_references_json TEXT,
      in_the_wild_exploitation TEXT,
      last_checked_at TEXT,
      created_at TEXT,
      updated_at TEXT
    );
    -- PHASE 16C materialized read flags (migration 0045).
    ALTER TABLE vulnerabilities ADD COLUMN has_poc INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE vulnerabilities ADD COLUMN has_detection_rule INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE vulnerabilities ADD COLUMN has_actor_link INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE vulnerabilities ADD COLUMN has_news_link INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE vulnerabilities ADD COLUMN index_tier INTEGER NOT NULL DEFAULT 2;
    CREATE TABLE actors (id TEXT PRIMARY KEY, name TEXT, slug TEXT, aliases TEXT);
    CREATE TABLE malware (id TEXT PRIMARY KEY, name TEXT, slug TEXT, family TEXT);
    CREATE TABLE iocs (id TEXT PRIMARY KEY, normalized_value TEXT, type TEXT, event_id TEXT);
    CREATE TABLE intelligence_events (id TEXT PRIMARY KEY, title TEXT, summary TEXT, severity TEXT, first_seen_at TEXT, status TEXT, content_hash TEXT, entities_json TEXT);
    CREATE TABLE articles (id TEXT PRIMARY KEY, title TEXT, slug TEXT, excerpt TEXT, severity TEXT, published_at TEXT, is_published INTEGER DEFAULT 1, canonical_intel_event_id TEXT);
    CREATE TABLE intelligence_reports (id TEXT PRIMARY KEY, intelligence_id TEXT, deduplication_key TEXT, content_hash TEXT);
    CREATE TABLE evidence (id TEXT PRIMARY KEY, event_id TEXT, source_id TEXT);
    CREATE TABLE relations (id TEXT PRIMARY KEY, source_entity_id TEXT, target_entity_id TEXT);
    CREATE TABLE ttp_mappings (id TEXT PRIMARY KEY, event_id TEXT);
  `);

  function wrap(sql: string, params: unknown[] = []) {
    return {
      bind(...args: unknown[]) {
        return wrap(sql, args);
      },
      async run() {
        const res = sqlite.prepare(sql).run(...(params as any[]));
        return { success: true, meta: { changes: Number(res.changes ?? 0) } };
      },
      async first() {
        return (sqlite.prepare(sql).get(...(params as any[])) ?? null) as any;
      },
      async all() {
        const results = sqlite.prepare(sql).all(...(params as any[]));
        return { success: true, results };
      },
      _sql: sql,
      _params: params,
    };
  }

  const db = {
    prepare(sql: string) {
      return wrap(sql);
    },
    async batch(statements: Array<{ run(): Promise<any> }>) {
      const out = [];
      for (const stmt of statements) {
        out.push(await stmt.run());
      }
      return out;
    },
  };

  return { sqlite, db };
}

const tempDirs: string[] = [];
afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function cloneRepoConfigs(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'p16a-env-'));
  tempDirs.push(dir);
  const files = [
    'wrangler.toml',
    'workers/api/wrangler.toml',
    'workers/ingest/wrangler.toml',
    'workers/mail/wrangler.toml',
    'workers/syndicate/wrangler.toml',
    'workers/malware-validation/wrangler.toml',
    'workers/source-fabric/wrangler.toml',
    'workers/source-fabric/src/index.ts',
    'workers/telegram-collector-do/wrangler.toml',
    'workers/telegram-collector-do/wrangler.preview.toml',
    'apps/web/wrangler.jsonc',
    '.github/workflows/zayron-malware-validation.yml',
  ];
  for (const rel of files) {
    const dest = path.join(dir, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(path.join(REPO_ROOT, rel), dest);
  }
  return dir;
}

describe('1. P0-1 & P1-12 — ISO-8601 UTC timestamps and diff-only updates', () => {
  it('standardizes timestamps to UTC ISO-8601 and eliminates datetime(now) in ingest/strategic writers', () => {
    const targetFiles = [
      'workers/ingest/src/cisaKevBackfill.ts',
      'workers/ingest/src/authoritativeVulnIngest.ts',
      'workers/ingest/src/ctiEnrichment.ts',
      'workers/ingest/src/iocIngest.ts',
      'workers/ingest/src/radarBackfill.ts',
      'workers/ingest/src/detectionRules.ts',
      'workers/ingest/src/osintWire.ts',
      'workers/ingest/src/index.ts',
      'packages/intelligence/src/vulnerability/strategicRunner.ts',
    ];
    for (const rel of targetFiles) {
      expect(readRepo(rel)).not.toContain("datetime('now')");
    }
  });

  it('cisaKevBackfill emits UTC ISO timestamps, preserves published_at, and skips unchanged rows on rerun', async () => {
    const { sqlite, db } = createSqliteD1();
    sqlite
      .prepare(
        `INSERT INTO vulnerabilities (id, cve_id, title, description, severity, is_exploited_in_wild, published_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)`,
      )
      .run(
        'vuln_cve-2026-10001',
        'CVE-2026-10001',
        'Legacy KEV Title',
        'Existing authoritative NVD description',
        'HIGH',
        '2025-05-01T12:00:00Z',
        '2025-05-01T12:00:00Z',
        '2025-05-01T12:00:00Z',
      );

    const kevPayload = {
      dateReleased: '2026-11-28',
      vulnerabilities: [
        {
          cveID: 'CVE-2026-10001',
          vulnerabilityName: 'KEV Advisory Title',
          shortDescription: 'KEV short description',
          vendorProject: 'Acme',
          product: 'Router',
          dateAdded: '2026-11-25',
          dueDate: '2026-12-16',
          knownRansomwareCampaignUse: 'Known',
        },
        {
          cveID: 'CVE-2026-10002',
          vulnerabilityName: 'Fresh KEV Entry',
          shortDescription: 'New bug',
          vendorProject: 'Beta',
          product: 'Agent',
          dateAdded: '2026-11-26',
          dueDate: '2026-12-17',
          knownRansomwareCampaignUse: 'Unknown',
        },
      ],
    };
    const fetchFn = (async () => new Response(JSON.stringify(kevPayload), { status: 200 })) as unknown as typeof fetch;

    const first = await runCisaKevBackfill({ DB: db, CISA_KEV_SYNC_ENABLED: 'true' }, { force: true, fetchFn });
    expect(first.entries_written).toBe(2);
    expect(first.acknowledged_unmodified).toBe(0);

    const existingRow = sqlite.prepare('SELECT * FROM vulnerabilities WHERE cve_id = ?').get('CVE-2026-10001') as any;
    const newRow = sqlite.prepare('SELECT * FROM vulnerabilities WHERE cve_id = ?').get('CVE-2026-10002') as any;
    expect(existingRow.published_at).toBe('2025-05-01T12:00:00Z');
    expect(existingRow.kev_date_added).toBe('2026-11-25');
    expect(existingRow.updated_at).toMatch(ISO_UTC_RE);
    expect(newRow.id).toBe('vuln_cve_2026_10002');
    expect(newRow.created_at).toMatch(ISO_UTC_RE);
    expect(newRow.updated_at).toMatch(ISO_UTC_RE);

    // Stamp an earlier updated_at so we prove an identical rerun leaves updated_at untouched.
    sqlite.prepare("UPDATE vulnerabilities SET updated_at = '2026-01-01T00:00:00Z', provenance_updated_at = '2026-01-01T00:00:00Z'").run();

    const second = await runCisaKevBackfill({ DB: db, CISA_KEV_SYNC_ENABLED: 'true' }, { force: true, fetchFn });
    expect(second.entries_written).toBe(0);
    expect(second.acknowledged_unmodified).toBe(2);

    const frozenRow = sqlite.prepare('SELECT updated_at, provenance_updated_at FROM vulnerabilities WHERE cve_id = ?').get('CVE-2026-10001') as any;
    expect(frozenRow.updated_at).toBe('2026-01-01T00:00:00Z');
    expect(frozenRow.provenance_updated_at).toBe('2026-01-01T00:00:00Z');
  });

  it('runAuthoritativeVulnIngest skips unmodified reruns cleanly without churning updated_at', async () => {
    const { sqlite, db } = createSqliteD1();
    const nvd = {
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-20001',
            published: '2026-11-20T10:00:00Z',
            lastModified: '2026-11-21T10:00:00Z',
            vulnStatus: 'Analyzed',
            descriptions: [{ lang: 'en', value: 'Buffer overflow in parser.' }],
            metrics: {
              cvssMetricV31: [
                { type: 'Primary', source: 'nvd@nist.gov', cvssData: { baseScore: 9.8, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
              ],
            },
            configurations: [],
            references: [],
          },
        },
      ],
    };
    const fetchFn = (async (input: any) => {
      const url = String(input);
      if (url.includes('services.nvd.nist.gov')) return new Response(JSON.stringify(nvd), { status: 200 });
      if (url.includes('cisa.gov')) return new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
      if (url.includes('api.first.org')) return new Response(JSON.stringify({ data: [] }), { status: 200 });
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    const pass1 = await runAuthoritativeVulnIngest({ DB: db }, { fetchFn });
    expect(pass1.persisted).toBe(1);
    expect(pass1.acknowledged_unmodified).toBe(0);

    sqlite.prepare("UPDATE vulnerabilities SET updated_at = '2026-01-02T00:00:00Z', provenance_updated_at = '2026-01-02T00:00:00Z' WHERE cve_id = 'CVE-2026-20001'").run();

    const pass2 = await runAuthoritativeVulnIngest({ DB: db }, { fetchFn });
    expect(pass2.persisted).toBe(0);
    expect(pass2.acknowledged_unmodified).toBe(1);

    const row = sqlite.prepare('SELECT updated_at, provenance_updated_at, created_at FROM vulnerabilities WHERE cve_id = ?').get('CVE-2026-20001') as any;
    expect(row.updated_at).toBe('2026-01-02T00:00:00Z');
    expect(row.provenance_updated_at).toBe('2026-01-02T00:00:00Z');
    expect(row.created_at).toMatch(ISO_UTC_RE);
  });
});

describe('2. P0-2 & P1-4 — Canonical row IDs and .bind() alignment', () => {
  it('canonicalCveRowId produces lowercase underscore IDs consistently across persistence and KEV', async () => {
    expect(canonicalCveRowId('CVE-2026-132147')).toBe('vuln_cve_2026_132147');

    const { sqlite, db } = createSqliteD1();
    // Pre-seed legacy hyphenated id row to prove ON CONFLICT(cve_id) never throws UNIQUE(cve_id)
    sqlite
      .prepare('INSERT INTO vulnerabilities (id, cve_id, title, description, severity, is_exploited_in_wild, published_at) VALUES (?, ?, ?, ?, ?, 0, ?)')
      .run('vuln_cve-2026-77777', 'CVE-2026-77777', 'Legacy', 'Legacy desc', 'MEDIUM', '2026-01-01T00:00:00Z');

    await persistNormalizedPreview(
      db as any,
      { database_name: PREVIEW_VULNERABILITY_DATABASE_NAME, database_id: PREVIEW_VULNERABILITY_DATABASE_ID },
      {
        identity: 'CVE-2026-77777',
        cveId: 'CVE-2026-77777',
        aliases: ['CVE-2026-77777'],
        products: ['widget'],
        affectedProducts: ['widget'],
        affectedVersions: ['< 2.0'],
        fixedVersions: ['2.0'],
        cwe: [],
        references: [],
        cvss: { score: 8.8, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
        severity: 'HIGH',
        exploitation: { status: 'KNOWN_EXPLOITED', sourceId: 'cisa-kev', evidence: ['listed'], dateAdded: '2026-11-20' },
        evidence: [],
        fields: {},
        relevance: 'CRITICAL',
        sourceRecords: [{
          sourceId: 'cisa-kev',
          sourceRecordId: 'CVE-2026-77777',
          sourceUrl: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
          rawPayload: { cveID: 'CVE-2026-77777' },
          contentHash: 'hash1',
          fetchedAt: '2026-11-20T00:00:00Z',
          parserVersion: '1',
          ingestionStatus: 'INGESTED',
        }],
        observedAt: '2026-11-20T00:00:00Z',
      } as any,
    );

    const row = sqlite.prepare('SELECT id, is_exploited_in_wild, published_at FROM vulnerabilities WHERE cve_id = ?').get('CVE-2026-77777') as any;
    expect(row.is_exploited_in_wild).toBe(1);
    expect(row.published_at).toBe('2026-01-01T00:00:00Z');
  });

  it('fixes workers/ingest/src/index.ts consumer vulnerabilities .bind() order so published_at receives an ISO timestamp, never -1', () => {
    const ingestSrc = readRepo('workers/ingest/src/index.ts').replace(/\r\n/g, '\n');
    const idx = ingestSrc.indexOf('`INSERT INTO vulnerabilities (\n              id, cve_id, title, description, severity, is_exploited_in_wild, published_at');
    expect(idx).toBeGreaterThan(-1);
    const block = ingestSrc.slice(idx, idx + 2000);
    const sqlEnd = block.indexOf('`', 1);
    expect(sqlEnd).toBeGreaterThan(1);
    const extractedSql = block.slice(1, sqlEnd);
    const bindStart = block.indexOf('.bind(');
    const runStart = block.indexOf('.run()', bindStart);
    expect(bindStart).toBeGreaterThan(-1);
    expect(runStart).toBeGreaterThan(bindStart);
    const bindText = block.slice(bindStart, runStart);
    const lines = bindText
      .split('\n')
      .map((s) => s.trim())
      .filter((s) => s && s !== '.bind(' && s !== ')');
    expect(lines[5]).toContain('exploitation.flag');
    expect(lines[6]).toContain('publishedAt');
    expect(lines[7]).toContain('exploitation.signal');
    expect(lines[8]).toContain('exploitation.signal');

    // Execute the exact SQL + bound parameter positions in real SQLite to prove types/columns align.
    const { sqlite } = createSqliteD1();
    sqlite
      .prepare(extractedSql)
      .run('vuln_cve_2026_88888', 'CVE-2026-88888', 'CVE-2026-88888 Security Advisory', 'Summary', 'HIGH', 0, '2026-11-28T12:00:00Z', -1, -1);
    const inserted = sqlite.prepare('SELECT is_exploited_in_wild, published_at, created_at, updated_at FROM vulnerabilities WHERE cve_id = ?').get('CVE-2026-88888') as any;
    expect(inserted.published_at).toBe('2026-11-28T12:00:00Z');
    expect(inserted.is_exploited_in_wild).toBe(0);
    expect(inserted.created_at).toMatch(ISO_UTC_RE);
  });
});

describe('3. P1-5 — Upstream parsers, monotonic KEV preservation & CTI guards', () => {
  it('never fabricates salsa.debian.org git URLs in NVD fallback or CVE.org parsers', () => {
    const fallback = extractAffectedFallback({
      affected: [{ vendor: 'Curl', product: 'curl', versions: [{ versionType: 'git', version: '0', lessThan: 'abcdef123456' }] }],
    });
    expect(fallback.references).toEqual([]);
    expect(fallback.affected).toContain('< commit abcdef123456');

    const { patch } = parseCveOrgRecord('CVE-2026-30001', {
      cveMetadata: { cveId: 'CVE-2026-30001' },
      containers: {
        cna: {
          providerMetadata: { shortName: 'curl' },
          affected: [{ vendor: 'Curl', product: 'curl', versions: [{ versionType: 'git', version: '0', lessThan: 'deadbeef1234' }] }],
        },
      },
    });
    expect(JSON.stringify(patch.references || [])).not.toContain('salsa.debian.org');
  });

  it('skips non-vulnerable CPE matches (vulnerable === false) and selects Primary CVSS preferring v4.0 > v3.1', () => {
    const records = extractNvdCves({
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-40001',
            descriptions: [{ lang: 'en', value: 'App vuln only.' }],
            metrics: {
              cvssMetricV31: [{ type: 'Secondary', source: '134c704f-9b21-4f2e-91b3-4a467353bcc0', cvssData: { baseScore: 7.5, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' } }],
              cvssMetricV40: [{ type: 'Primary', source: 'nvd@nist.gov', cvssData: { baseScore: 8.7, vectorString: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N' } }],
            },
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      { vulnerable: false, criteria: 'cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*', versionEndExcluding: '99.9' },
                      { vulnerable: true, criteria: 'cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*', versionEndExcluding: '2.1.0' },
                    ],
                  },
                ],
              },
            ],
          },
        },
      ],
    });
    expect(records).toHaveLength(1);
    expect(records[0].cvss_score).toBe(8.7);
    expect(records[0].cvss_source_type).toBe('Primary');
    expect(records[0].vendor).toBe('acme');
    expect(records[0].product).toBe('widget');
    expect(records[0].fixed_versions).toEqual(['2.1.0']);
  });

  it('preserves KEV status monotonically when fetchKevCatalog fails during authoritative ingest', async () => {
    const { sqlite, db } = createSqliteD1();
    sqlite
      .prepare(
        `INSERT INTO vulnerabilities (id, cve_id, title, description, severity, is_exploited_in_wild, kev_due_date, in_the_wild_exploitation, published_at, provenance_state)
         VALUES ('vuln_cve_2026_45001', 'CVE-2026-45001', 'KEV row', 'desc', 'CRITICAL', 1, '2026-12-15', 'CONFIRMED', '2026-01-01T00:00:00Z', 'AUTHORITATIVE_VERIFIED')`,
      )
      .run();

    const nvd = {
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-45001',
            published: '2026-02-01T00:00:00Z',
            descriptions: [{ lang: 'en', value: 'desc' }],
            metrics: { cvssMetricV31: [{ type: 'Primary', cvssData: { baseScore: 9.1, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } }] },
          },
        },
      ],
    };
    const fetchFn = (async (input: any) => {
      const url = String(input);
      if (url.includes('services.nvd.nist.gov')) return new Response(JSON.stringify(nvd), { status: 200 });
      return new Response('KEV temporarily unavailable', { status: 503 });
    }) as unknown as typeof fetch;

    const res = await runAuthoritativeVulnIngest({ DB: db }, { fetchFn });
    expect(res.errors.join(' ')).toContain('KEV_UNAVAILABLE');

    const row = sqlite.prepare('SELECT is_exploited_in_wild, kev_due_date, in_the_wild_exploitation, published_at FROM vulnerabilities WHERE cve_id = ?').get('CVE-2026-45001') as any;
    expect(row.is_exploited_in_wild).toBe(1);
    expect(row.kev_due_date).toBe('2026-12-15');
    expect(row.in_the_wild_exploitation).toBe('CONFIRMED');
    expect(row.published_at).toBe('2026-01-01T00:00:00Z');
  });

  it('prevents OSV ecosystem from overwriting existing affected_vendor and preserves VALIDATED poc_validation', async () => {
    const merged = mergeEnrichment([
      { affected_vendor: 'Debian', affected_product: 'debbugs' },
      { affected_vendor: 'Debian:13', affected_product: 'debbugs-pkg', fixed_versions: ['2.6.6'] },
    ]);
    expect(merged.affected_vendor).toBe('Debian');
    expect(merged.affected_product).toBe('debbugs');

    const { sqlite, db } = createSqliteD1();
    sqlite
      .prepare(
        `INSERT INTO vulnerabilities (id, cve_id, title, description, severity, affected_vendor, affected_product, poc_validation)
         VALUES ('vuln_cve_2026_50001', 'CVE-2026-50001', 'Title', 'Desc', 'HIGH', 'Apache', 'Struts', 'VALIDATED')`,
      )
      .run();

    const fetchFn = (async (input: any) => {
      const url = String(input);
      if (url.includes('cveawg.mitre.org')) return new Response('not found', { status: 404 });
      if (url.includes('api.osv.dev')) {
        return new Response(
          JSON.stringify({
            id: 'GHSA-1234',
            aliases: ['CVE-2026-50001'],
            affected: [{ package: { ecosystem: 'Maven', name: 'struts-core' }, ranges: [{ type: 'ECOSYSTEM', events: [{ fixed: '2.5.33' }] }] }],
          }),
          { status: 200 },
        );
      }
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await enrichOneCve({ DB: db }, 'CVE-2026-50001', { fetchFn, persistSnapshots: false });

    const row = sqlite.prepare('SELECT affected_vendor, affected_product, poc_validation, fixed_versions_json FROM vulnerabilities WHERE cve_id = ?').get('CVE-2026-50001') as any;
    expect(row.affected_vendor).toBe('Apache');
    expect(row.affected_product).toBe('Struts');
    expect(row.poc_validation).toBe('VALIDATED');
    expect(JSON.parse(row.fixed_versions_json)).toEqual(['2.5.33']);
  });
});

describe('4. P0-5 & P1-7 — Source-fabric fail-closed auth & API SYNTHETIC_UNVERIFIED quarantine', () => {
  it('removes hardcoded bearer secret from source-fabric and fails closed when PIPELINE_TEST_TOKEN is unset', async () => {
    const src = readRepo('workers/source-fabric/src/index.ts');
    expect(src).not.toContain('03697f207cf44792aaf4abf900443a77');

    expect(isAuthorizedPipelineRequest(new Request('https://x.test/internal/controlled-cisa-test', {
      method: 'POST',
      headers: { authorization: 'Bearer undefined' },
    }), { PIPELINE_TEST_TOKEN: '' })).toBe(false);

    const resEmpty = await sourceFabricWorker.fetch(
      new Request('https://x.test/internal/controlled-cisa-test', {
        method: 'POST',
        headers: { authorization: 'Bearer 03697f207cf44792aaf4abf900443a77' },
      }),
      { PIPELINE_TEST_TOKEN: '' } as any,
    );
    expect(resEmpty.status).toBe(404);

    const resUndefinedBearer = await sourceFabricWorker.fetch(
      new Request('https://x.test/internal/v3-pilot-vectorize-query', {
        method: 'POST',
        headers: { authorization: 'Bearer undefined' },
      }),
      {} as any,
    );
    expect(resUndefinedBearer.status).toBe(404);
  });

  it('quarantines SYNTHETIC_UNVERIFIED vulnerabilities from /api/v1/search and /api/v1/threats/:id and uses published_at/modified_at', async () => {
    const { sqlite, db } = createSqliteD1();
    sqlite
      .prepare(
        `INSERT INTO vulnerabilities (id, cve_id, title, description, severity, cvss_score, provenance_state, published_at, modified_at, created_at, updated_at)
         VALUES
           ('vuln_cve_2026_90001', 'CVE-2026-90001', 'SYNTHBAD Fake Vuln', 'Synthetic test row', 'CRITICAL', 9.9, 'SYNTHETIC_UNVERIFIED', '2026-11-20T00:00:00Z', '2026-11-21T00:00:00Z', '2026-11-20T00:00:00Z', '2026-11-21T00:00:00Z'),
           ('vuln_cve_2026_90002', 'CVE-2026-90002', 'SYNTHGOOD Real Vuln', 'Verified advisory', 'HIGH', 8.1, 'AUTHORITATIVE_VERIFIED', '2026-11-22T00:00:00Z', '2026-11-23T00:00:00Z', '2026-11-22T00:00:00Z', '2026-11-23T00:00:00Z')`,
      )
      .run();

    const env = { DB: db, ENVIRONMENT: 'production', ALLOWED_ORIGINS: 'https://zayron-x.co' } as any;
    const ctx = { waitUntil() {}, passThroughOnException() {} } as any;

    const searchRes = await apiWorker.fetch(new Request('https://api.zayron-x.co/api/v1/search?q=SYNTH'), env, ctx);
    expect(searchRes.status).toBe(200);
    const searchJson = (await searchRes.json()) as any;
    const foundCves = (searchJson?.data?.vulnerabilities || []).map((v: any) => v.cve_id);
    expect(foundCves).not.toContain('CVE-2026-90001');
    expect(foundCves).toContain('CVE-2026-90002');

    const synthThreatRes = await apiWorker.fetch(new Request('https://api.zayron-x.co/api/v1/threats/CVE-2026-90001'), env, ctx);
    expect(synthThreatRes.status).toBe(404);

    const authThreatRes = await apiWorker.fetch(new Request('https://api.zayron-x.co/api/v1/threats/CVE-2026-90002'), env, ctx);
    expect(authThreatRes.status).toBe(200);
    const authJson = (await authThreatRes.json()) as any;
    expect(authJson?.data?.first_seen_at).toBe('2026-11-22T00:00:00Z');
    expect(authJson?.data?.last_updated_at).toBe('2026-11-23T00:00:00Z');
  });
});

describe('5. P0-4, P1-8 & P2-2 — Environment isolation guardrails and CI parity', () => {
  it('passes checkEnvIsolation on the repository configs and workflows', () => {
    expect(checkEnvIsolation(REPO_ROOT)).toEqual({ ok: true, errors: [] });
  });

  it('rejects production DB bleed, shared preview DB, preview-production name mismatch, legacy workflow origin, and hardcoded tokens', () => {
    {
      const dir = cloneRepoConfigs();
      fs.appendFileSync(
        path.join(dir, 'workers/malware-validation/wrangler.toml'),
        '\n[[d1_databases]]\nbinding = "DB"\ndatabase_name = "zayron-x-db"\ndatabase_id = "c19c8f45-801b-4034-bd76-402e5e5389b5"\n',
      );
      const res = checkEnvIsolation(dir);
      expect(res.ok).toBe(false);
      expect(res.errors).toContain('MALWARE_VALIDATION_BINDS_PRODUCTION_D1');
    }

    {
      const dir = cloneRepoConfigs();
      fs.appendFileSync(
        path.join(dir, 'workers/source-fabric/wrangler.toml'),
        '\n[[env.staging.d1_databases]]\nbinding = "SOURCE_STATE"\ndatabase_name = "zayron-x-preview-db"\ndatabase_id = "34962f8f-abd1-4b0b-8bd7-b4eab59bd902"\n',
      );
      const res = checkEnvIsolation(dir);
      expect(res.ok).toBe(false);
      expect(res.errors).toContain('SOURCE_FABRIC_BINDS_SHARED_PREVIEW_DB');
    }

    {
      const dir = cloneRepoConfigs();
      const webPath = path.join(dir, 'apps/web/wrangler.jsonc');
      fs.writeFileSync(webPath, fs.readFileSync(webPath, 'utf8').replace('"name": "zayron-x-web-preview"', '"name": "zayron-x-web"'));
      const res = checkEnvIsolation(dir);
      expect(res.ok).toBe(false);
      expect(res.errors).toContain('WEB_TOPLEVEL_PREVIEW_USES_PRODUCTION_WORKER_NAME');
    }

    {
      const dir = cloneRepoConfigs();
      const wfPath = path.join(dir, '.github/workflows/zayron-malware-validation.yml');
      fs.writeFileSync(
        wfPath,
        fs.readFileSync(wfPath, 'utf8').replace('https://zayron-x-malware-validation-validation.aabusabih.workers.dev', 'https://zayron-x-malware-validation.aabusabih.workers.dev'),
      );
      const res = checkEnvIsolation(dir);
      expect(res.ok).toBe(false);
      expect(res.errors).toContain('MALWARE_WORKFLOW_TARGETS_LEGACY_TOPLEVEL_ORIGIN');
    }
  });

  it('wires unit tests, provenance, apps/web typecheck, and env-isolation into corpus_parity_ci.yml', () => {
    const ci = readRepo('.github/workflows/corpus_parity_ci.yml');
    expect(ci).toContain('bun run test:unit');
    expect(ci).toContain('bun run check:provenance');
    expect(ci).toContain('apps/web/tsconfig.json');
    expect(ci).toContain('bun run check:env-isolation');
  });
});
