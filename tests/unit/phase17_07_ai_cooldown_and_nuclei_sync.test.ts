/**
 * PHASE 17.07 — Unblock AI analyst gate cooldown / blast-radius calibration
 * and fix Nuclei catalog sync pruning + >200 vuln flag refresh.
 */
import { Database } from 'bun:sqlite';
import { describe, expect, it } from 'bun:test';
import {
  buildStrategicBriefPrompt,
  buildStrategicRepairPrompt,
  validateStrategicBriefGrounding,
  type StrategicBrief,
  type StrategicCveFacts,
} from '../../packages/intelligence/src/vulnerability/strategicAssessment';
import {
  STRATEGIC_WORKFLOW,
  checkSemanticGateCooldown,
  computeStrategicInputHash,
  runStrategicCveAnalysis,
} from '../../packages/intelligence/src/vulnerability/strategicRunner';
import { syncDetectionRules } from '../../workers/ingest/src/detectionRules';

function sqliteD1(db: Database) {
  const stmt = (sql: string, params: unknown[] = []) => ({
    sql,
    params,
    bind(...next: unknown[]) {
      return stmt(sql, next);
    },
    async first<T = unknown>() {
      return (db.prepare(sql).get(...params) as T | undefined) ?? null;
    },
    async all<T = unknown>() {
      return { results: db.prepare(sql).all(...params) as T[] };
    },
    async run() {
      const info = db.prepare(sql).run(...params);
      return { success: true, meta: { changes: info.changes } };
    },
  });
  return {
    prepare: (sql: string) => stmt(sql),
    async batch(statements: Array<ReturnType<typeof stmt>>) {
      const tx = db.transaction(() => {
        const results: Array<{ success: true; results: unknown[] }> = [];
        for (const s of statements) {
          db.prepare(s.sql).run(...s.params);
          results.push({ success: true, results: [] });
        }
        return results;
      });
      return tx();
    },
  } as unknown as D1Database;
}

function buildStrategicDb(): Database {
  const db = new Database(':memory:');
  db.exec(`
    CREATE TABLE ai_runs (
      id TEXT PRIMARY KEY,
      workflow TEXT NOT NULL,
      model_id TEXT NOT NULL,
      prompt_tokens INTEGER,
      completion_tokens INTEGER,
      cost_estimated_usd REAL,
      duration_ms INTEGER,
      status TEXT NOT NULL,
      created_at TEXT NOT NULL,
      prompt_version TEXT,
      error_code TEXT,
      input_hash TEXT,
      retrieved_event_ids TEXT
    );
    CREATE TABLE vulnerabilities (
      id TEXT PRIMARY KEY,
      cve_id TEXT NOT NULL,
      title TEXT NOT NULL DEFAULT 'Test CVE',
      description TEXT,
      severity TEXT NOT NULL DEFAULT 'CRITICAL',
      cvss_score REAL,
      cvss_vector TEXT,
      epss_score REAL,
      epss_percentile REAL,
      is_exploited_in_wild INTEGER NOT NULL DEFAULT 0,
      affected_vendor TEXT,
      affected_product TEXT,
      patch_url TEXT,
      kev_due_date TEXT,
      affected_versions_json TEXT NOT NULL DEFAULT '[]',
      fixed_versions_json TEXT NOT NULL DEFAULT '[]',
      cwe_ids_json TEXT DEFAULT '[]',
      references_json TEXT DEFAULT '[]',
      vuln_status TEXT,
      cvss_source_provider TEXT,
      cvss_source_type TEXT,
      ssvc_json TEXT,
      public_poc_status TEXT,
      poc_validation TEXT,
      in_the_wild_exploitation TEXT,
      modified_at TEXT,
      published_at TEXT,
      updated_at TEXT,
      provenance_state TEXT NOT NULL DEFAULT 'AUTHORITATIVE_VERIFIED',
      strategic_brief_json TEXT,
      strategic_brief_version TEXT,
      strategic_brief_generated_at TEXT,
      has_poc INTEGER NOT NULL DEFAULT 0,
      has_detection_rule INTEGER NOT NULL DEFAULT 0,
      has_news_link INTEGER NOT NULL DEFAULT 0,
      index_tier INTEGER NOT NULL DEFAULT 2
    );
  `);
  return db;
}

function makeBriefForCve(cveId: string, blastRadius: string, attackPath: string): StrategicBrief {
  return {
    executive_bluf: `${cveId} allows unauthenticated remote attackers to execute arbitrary code inside the affected component.`,
    exploitation_mechanics: {
      attack_path: attackPath,
      preconditions: ['Attacker supplies crafted input to the exposed parser or configuration endpoint.'],
      blast_radius: blastRadius,
      public_exploitation: 'CONFIRMED_KEV',
    },
    operational_prioritization: {
      rationale: `${cveId} carries active CISA KEV exploitation and high severity, requiring immediate P0 remediation.`,
      remediation_sla: '24–48 hours',
      priority: 'P0',
    },
    defender_playbook: {
      immediate_actions: ['Apply vendor patch or isolate untrusted input handling immediately.'],
      upgrade_targets: [],
      detection_focus: ['Monitor worker crash loops and unexpected child-process invocations.'],
    },
  };
}

describe('Phase 17.07 — 1. AI gate cooldown & poison-pill isolation', () => {
  it('records input_hash + retrieved_event_ids, cools down poison-pill CVEs, and lets subsequent KEVs fill the batch', async () => {
    const sqlite = buildStrategicDb();
    const insertVuln = sqlite.prepare(`
      INSERT INTO vulnerabilities (
        id, cve_id, title, description, severity, cvss_score, cvss_vector, epss_score, epss_percentile,
        is_exploited_in_wild, affected_vendor, affected_product, cwe_ids_json, provenance_state
      ) VALUES (?, ?, ?, ?, 'CRITICAL', ?, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', ?, 0.99, 1, 'Vendor', 'Product', '["CWE-787"]', 'AUTHORITATIVE_VERIFIED')
    `);

    // Highest-priority CVE is a poison pill; next 3 must fill limit: 3 once cooled down.
    insertVuln.run('v0', 'CVE-2026-10000', 'Poison CVE', 'Denial of service crash in daemon.', 10.0, 0.99);
    insertVuln.run('v1', 'CVE-2026-10001', 'Next KEV 1', 'Allows unauthenticated attackers to execute arbitrary code.', 9.8, 0.95);
    insertVuln.run('v2', 'CVE-2026-10002', 'Next KEV 2', 'Allows unauthenticated attackers to execute arbitrary code.', 9.7, 0.94);
    insertVuln.run('v3', 'CVE-2026-10003', 'Next KEV 3', 'Allows unauthenticated attackers to execute arbitrary code.', 9.6, 0.93);

    const db = sqliteD1(sqlite);
    const ai = {
      async run(_model: string, input: any) {
        const userText = String(input?.messages?.[1]?.content || '');
        const match = userText.match(/CVE_ID:\s*(CVE-\d{4}-\d+)/);
        const cve = match ? match[1] : 'UNKNOWN';
        // Return inflated claim for the poison CVE to trigger SEMANTIC_GATE:BLAST_RADIUS_INFLATION
        const blast = cve === 'CVE-2026-10000'
          ? 'Full compromise of the server with root access and arbitrary code execution.'
          : 'Unauthenticated attackers can trigger arbitrary code execution inside the parser worker process.';
        return {
          response: JSON.stringify(
            makeBriefForCve(cve, blast, 'A crafted request exploits memory handling inside the exposed parser component.'),
          ),
          usage: { prompt_tokens: 500, completion_tokens: 300 },
        };
      },
    };

    // Pass 1: CVE-2026-10000 fails SEMANTIC_GATE and records input_hash + retrieved_event_ids;
    // CVE-2026-10001 and CVE-2026-10002 succeed in the same batch of 3.
    const pass1 = await runStrategicCveAnalysis({ DB: db, AI: ai }, { limit: 3 });
    expect(pass1.generated).toBe(2);
    expect(pass1.cves).toEqual(['CVE-2026-10001', 'CVE-2026-10002']);

    const failRow = sqlite
      .prepare("SELECT status, error_code, input_hash, retrieved_event_ids FROM ai_runs WHERE status = 'FAILED'")
      .get() as { status: string; error_code: string; input_hash: string; retrieved_event_ids: string };
    expect(failRow.error_code.startsWith('SEMANTIC_GATE:BLAST_RADIUS_INFLATION')).toBe(true);
    expect(typeof failRow.input_hash).toBe('string');
    expect(failRow.input_hash.length).toBe(32);
    expect(failRow.retrieved_event_ids).toBe('["CVE-2026-10000"]');

    // Pass 2: CVE-2026-10000 is skipped by cooldown; CVE-2026-10003 fills the run cleanly!
    const pass2 = await runStrategicCveAnalysis({ DB: db, AI: ai }, { limit: 3 });
    expect(pass2.skipped.COOLDOWN_SEMANTIC_GATE).toBe(1);
    expect(pass2.generated).toBe(1);
    expect(pass2.cves).toEqual(['CVE-2026-10003']);

    // If canonical NVD facts change, input_hash changes and cooldown resets automatically.
    const poisonRowBefore = sqlite
      .prepare('SELECT * FROM vulnerabilities WHERE cve_id = ?')
      .get('CVE-2026-10000') as Record<string, unknown>;
    const hashBefore = await computeStrategicInputHash({
      cve_id: 'CVE-2026-10000',
      description: String(poisonRowBefore.description),
      severity: 'CRITICAL',
      cvss_score: 10.0,
      cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      epss_score: 0.99,
      epss_percentile: 0.99,
      known_exploited: true,
      kev_due_date: null,
      vendor: 'Vendor',
      product: 'Product',
      cwe_ids: ['CWE-787'],
      affected_versions: [],
      fixed_versions: [],
    });
    expect((await checkSemanticGateCooldown(db, 'CVE-2026-10000', hashBefore)).cooledDown).toBe(true);

    const hashAfterNvdUpdate = await computeStrategicInputHash({
      cve_id: 'CVE-2026-10000',
      description: 'Updated NVD description: remote attackers can execute arbitrary code.',
      severity: 'CRITICAL',
      cvss_score: 10.0,
      cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      epss_score: 0.99,
      epss_percentile: 0.99,
      known_exploited: true,
      kev_due_date: null,
      vendor: 'Vendor',
      product: 'Product',
      cwe_ids: ['CWE-787'],
      affected_versions: [],
      fixed_versions: [],
    });
    expect(hashAfterNvdUpdate).not.toBe(hashBefore);
    expect((await checkSemanticGateCooldown(db, 'CVE-2026-10000', hashAfterNvdUpdate)).cooledDown).toBe(false);
  });

  it('enforces 72h repeat cooldown after >= 2 SEMANTIC_GATE failures on unchanged facts', async () => {
    const sqlite = buildStrategicDb();
    const db = sqliteD1(sqlite);
    const ins = sqlite.prepare(`
      INSERT INTO ai_runs (id, workflow, model_id, duration_ms, status, created_at, prompt_version, error_code, input_hash, retrieved_event_ids)
      VALUES (?, ?, '@cf/google/gemma-4-26b-a4b-it', 100, 'FAILED', ?, 'ai_analyst_assessment.v4', 'SEMANTIC_GATE:BLAST_RADIUS_INFLATION', ?, ?)
    `);
    const now = Date.now();
    const thirtyHoursAgo = new Date(now - 30 * 60 * 60 * 1000).toISOString();
    const fiftyHoursAgo = new Date(now - 50 * 60 * 60 * 1000).toISOString();

    ins.run('r1', STRATEGIC_WORKFLOW, thirtyHoursAgo, 'hash_repeat', '["CVE-2026-77777"]');
    // Only 1 failure >24h ago -> 24h cooldown expired
    expect((await checkSemanticGateCooldown(db, 'CVE-2026-77777', 'hash_repeat', now)).cooledDown).toBe(false);

    ins.run('r2', STRATEGIC_WORKFLOW, fiftyHoursAgo, 'hash_repeat', '["CVE-2026-77777"]');
    // >= 2 failures -> 72h cooldown active at 30h age
    const second = await checkSemanticGateCooldown(db, 'CVE-2026-77777', 'hash_repeat', now);
    expect(second.cooledDown).toBe(true);
    expect(second.windowHours).toBe(72);
  });
});

describe('Phase 17.07 — 2. Blast-radius gate calibration & prompt alignment', () => {
  const brotliFacts: StrategicCveFacts = {
    cve_id: 'CVE-2026-111497',
    description:
      'Google Brotli contains an unchecked return value vulnerability that allows a remote unauthenticated attacker to corrupt adjacent decoder state memory, disclose sensitive memory contents, cause a denial of service, or potentially execute arbitrary code using a crafted Brotli-compressed stream.',
    severity: 'CRITICAL',
    cvss_score: 9.2,
    cvss_vector: 'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    epss_score: 0.85,
    epss_percentile: 0.99,
    known_exploited: true,
    kev_due_date: '2026-12-10',
    vendor: 'google',
    product: 'brotli',
    cwe_ids: ['CWE-787', 'CWE-252'],
    affected_versions: [],
    fixed_versions: [],
  };

  const gitlabFacts: StrategicCveFacts = {
    cve_id: 'CVE-2026-97229',
    description:
      'GitLab Community Edition and Enterprise Edition contain a integer overflow or wraparound vulnerability that could allow an unauthenticated user to execute arbitrary code on the GitLab server via a specially crafted regular expression in a CI/CD configuration, due to insufficient regular expression validation.',
    severity: 'CRITICAL',
    cvss_score: 10.0,
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    epss_score: 0.72,
    epss_percentile: 0.98,
    known_exploited: true,
    kev_due_date: '2026-12-10',
    vendor: 'gitlab',
    product: 'gitlab',
    cwe_ids: ['CWE-190'],
    affected_versions: [],
    fixed_versions: [],
  };

  const dosOnlyFacts: StrategicCveFacts = {
    cve_id: 'CVE-2015-5477',
    description: 'An assertion failure in BIND named allows remote attackers to cause a denial of service (daemon exit) via a crafted TKEY query.',
    severity: 'HIGH',
    cvss_score: 7.8,
    cvss_vector: 'AV:N/AC:L/Au:N/C:N/I:N/A:C',
    epss_score: 0.91,
    epss_percentile: 0.99,
    known_exploited: true,
    kev_due_date: '2026-12-10',
    vendor: 'isc',
    product: 'bind',
    cwe_ids: ['CWE-20'],
    affected_versions: [],
    fixed_versions: [],
  };

  it('permits grounded component-scoped arbitrary code execution on Google Brotli and GitLab', () => {
    const brotliBrief = makeBriefForCve(
      'CVE-2026-111497',
      'Decoder memory corruption, sensitive memory disclosure, denial of service, or arbitrary code execution within the Brotli decoder process.',
      'A crafted Brotli-compressed stream exploits an unchecked return value in the decoder, enabling arbitrary code execution in the affected component.',
    );
    expect(validateStrategicBriefGrounding(brotliBrief, brotliFacts)).toEqual([]);

    const gitlabBrief = makeBriefForCve(
      'CVE-2026-97229',
      'Arbitrary code execution within the GitLab CI/CD validation service process via integer wraparound.',
      'An unauthenticated attacker submits a crafted CI/CD regular expression triggering arbitrary code execution in the GitLab instance.',
    );
    expect(validateStrategicBriefGrounding(gitlabBrief, gitlabFacts)).toEqual([]);
  });

  it('still rejects "Full compromise of the ... server", "root access", and DoS->RCE inflation', () => {
    const gitlabHyperbole = makeBriefForCve(
      'CVE-2026-97229',
      'Full compromise of the GitLab server, enabling arbitrary code execution with root privileges.',
      'An unauthenticated attacker sends a crafted CI/CD regex.',
    );
    const gitlabViolations = validateStrategicBriefGrounding(gitlabHyperbole, gitlabFacts);
    expect(gitlabViolations.some((v) => v.startsWith('BLAST_RADIUS_INFLATION'))).toBe(true);

    const dosHyperbole = makeBriefForCve(
      'CVE-2015-5477',
      'Remote arbitrary code execution on DNS servers.',
      'A crafted TKEY query triggers an assertion failure in named.',
    );
    const dosViolations = validateStrategicBriefGrounding(dosHyperbole, dosOnlyFacts);
    expect(dosViolations.some((v) => v.startsWith('BLAST_RADIUS_INFLATION'))).toBe(true);

    const prompt = buildStrategicBriefPrompt(gitlabFacts);
    const repair = buildStrategicRepairPrompt(gitlabFacts, '{}', 'SEMANTIC_GATE:BLAST_RADIUS_INFLATION');
    expect(prompt.systemPrompt).toContain('full compromise of the server/host/system');
    expect(repair.systemPrompt).toContain('Scope impact strictly to the affected component or process');
  });
});

describe('Phase 17.07 — 3. Nuclei catalog sync pruning, self-heal, and >200 vuln flags refresh', () => {
  it('bypasses stale uncataloged cache, prunes 2021/2022 non-catalog rows, and refreshes >200 catalog has_detection_rule flags', async () => {
    const db = new Database(':memory:');
    db.exec(`
      CREATE TABLE vulnerabilities (
        id TEXT PRIMARY KEY,
        cve_id TEXT NOT NULL,
        provenance_state TEXT NOT NULL DEFAULT 'AUTHORITATIVE_VERIFIED',
        description TEXT DEFAULT 'Verified vulnerability',
        affected_vendor TEXT DEFAULT 'Vendor',
        cvss_score REAL DEFAULT 8.5,
        cwe_ids_json TEXT DEFAULT '["CWE-79"]',
        affected_versions_json TEXT DEFAULT '[]',
        fixed_versions_json TEXT DEFAULT '[]',
        strategic_brief_json TEXT,
        epss_score REAL DEFAULT 0.1,
        is_exploited_in_wild INTEGER NOT NULL DEFAULT 0,
        patch_url TEXT,
        references_json TEXT DEFAULT '[]',
        has_poc INTEGER NOT NULL DEFAULT 0,
        has_detection_rule INTEGER NOT NULL DEFAULT 0,
        has_actor_link INTEGER NOT NULL DEFAULT 0,
        has_news_link INTEGER NOT NULL DEFAULT 0,
        index_tier INTEGER NOT NULL DEFAULT 2
      );
      CREATE TABLE cve_pocs (cve_id TEXT NOT NULL);
      CREATE TABLE threat_actors (cves_json TEXT);
      CREATE TABLE entity_mentions (news_id TEXT, entity_type TEXT, entity_slug TEXT);
      CREATE TABLE news_articles (id TEXT, status TEXT);
      CREATE TABLE detection_rules (
        id TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        match_key TEXT NOT NULL,
        name TEXT NOT NULL,
        path TEXT NOT NULL,
        severity TEXT,
        repo TEXT NOT NULL,
        url TEXT NOT NULL,
        synced_at TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `);

    const insVuln = db.prepare('INSERT INTO vulnerabilities (id, cve_id, is_exploited_in_wild, has_detection_rule) VALUES (?, ?, ?, ?)');
    // 220 live 2026 catalog CVEs that should ALL get has_detection_rule = 1 (> 200 old cap!)
    const catalog2026: string[] = [];
    for (let i = 1; i <= 220; i += 1) {
      const cve = `CVE-2026-${10000 + i}`;
      catalog2026.push(cve);
      insVuln.run(`v_2026_${i}`, cve, i <= 20 ? 1 : 0, 0);
    }
    // 1 pruned catalog CVE that previously had has_detection_rule = 1
    insVuln.run('v_pruned_catalog', 'CVE-2021-99999', 0, 1);

    // Seed 60 stale 2021/2022 rules with fresh synced_at (< 24h) — mostly non-catalog!
    const recentIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    const insRule = db.prepare(`
      INSERT INTO detection_rules (id, source, rule_id, kind, match_key, name, path, severity, repo, url, synced_at, created_at)
      VALUES (?, 'nuclei', ?, 'cve', ?, ?, ?, null, 'projectdiscovery/nuclei-templates', 'https://example.test', ?, ?)
    `);
    for (let i = 1; i <= 60; i += 1) {
      const cve = i === 1 ? 'CVE-2021-99999' : `CVE-2021-${80000 + i}`;
      const p = `http/cves/2021/${cve}.yaml`;
      insRule.run(`nuclei:${p}`, cve, cve, `${cve} (Nuclei)`, p, recentIso, recentIso);
    }

    // Real GitHub repo has > 1,200 templates; 1,050 2025 + 220 2026 catalog templates
    // push all 60 stale 2021 non-catalog rows out of MAX_NUCLEI_RULES (1,200).
    const nucleiTree = [
      ...Array.from({ length: 59 }, (_, i) => ({ path: `http/cves/2021/CVE-2021-${80002 + i}.yaml`, type: 'blob' })),
      ...Array.from({ length: 1050 }, (_, i) => ({ path: `http/cves/2025/CVE-2025-${20000 + i}.yaml`, type: 'blob' })),
      ...catalog2026.map((cve) => ({ path: `http/cves/2026/${cve}.yaml`, type: 'blob' })),
    ];

    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u.includes('nuclei-templates')) {
        return new Response(JSON.stringify({ tree: nucleiTree }), { status: 200 });
      }
      if (u.includes('SigmaHQ')) {
        return new Response(JSON.stringify({ tree: [{ path: 'rules/network/net_qakbot.yml', type: 'blob' }] }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    }) as unknown as typeof fetch;

    try {
      const result = await syncDetectionRules({ DB: sqliteD1(db) });
      expect(result.status).toBe('OK');
      expect(result.pruned).toBe(60);
      expect(result.catalogMatched).toBe(220);

      const remainingOld = db.prepare("SELECT COUNT(*) AS n FROM detection_rules WHERE match_key LIKE 'CVE-2021-%'").get() as { n: number };
      expect(remainingOld.n).toBe(0);

      const count2026 = db.prepare("SELECT COUNT(*) AS n FROM detection_rules WHERE source = 'nuclei' AND match_key LIKE 'CVE-2026-%'").get() as { n: number };
      expect(count2026.n).toBe(220);

      const flagged2026 = db.prepare("SELECT COUNT(*) AS n FROM vulnerabilities WHERE cve_id LIKE 'CVE-2026-%' AND has_detection_rule = 1").get() as { n: number };
      expect(flagged2026.n).toBe(220);

      const prunedFlagCleared = db.prepare("SELECT has_detection_rule FROM vulnerabilities WHERE cve_id = 'CVE-2021-99999'").get() as { has_detection_rule: number };
      expect(prunedFlagCleared.has_detection_rule).toBe(0);

      // Fail-closed test: if GitHub Nuclei returns 403 rate limit on a forced run, existing Nuclei rules are NEVER wiped.
      globalThis.fetch = (async (input: RequestInfo | URL) => {
        const u = String(input);
        if (u.includes('nuclei-templates')) return new Response('rate limit', { status: 403 });
        return new Response(JSON.stringify({ tree: [{ path: 'rules/network/net_qakbot.yml', type: 'blob' }] }), { status: 200 });
      }) as unknown as typeof fetch;

      const rateLimited = await syncDetectionRules({ DB: sqliteD1(db) }, { force: true });
      expect(rateLimited.status).toBe('OK');
      expect(rateLimited.fetchErrors).toContain('nuclei:HTTP_403');
      const countAfter403 = db.prepare("SELECT COUNT(*) AS n FROM detection_rules WHERE source = 'nuclei'").get() as { n: number };
      expect(countAfter403.n).toBe(1200);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
