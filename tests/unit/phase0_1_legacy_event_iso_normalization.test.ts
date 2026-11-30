/**
 * PHASE 0.1 — legacy `intelligence_events` timestamps must never leave the API
 * or a JSON-LD node as `YYYY-MM-DD HH:MM:SS`.
 *
 * Live production evidence: CVE-2026-85706 failed the golden-100 audit with
 * `DATE_NOT_ISO` / `DATE_PUBLISHED_NOT_ISO` because the detail report projected
 * `intelligence_events.first_seen_at` (`2026-09-11 00:00:00`) verbatim into
 * JSON-LD. The vulnerability row itself was already ISO.
 *
 * The detail route is executed here as the real source block (the Worker cannot
 * be imported whole: workerd-only Workflow/WASM imports), with synthetic D1
 * reads and the same production projection functions — the harness
 * `withheld_disclosure_guard.test.ts` and `gemini_analysis_integrity_close.test.tsx`
 * already use.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { toIsoUtc } from '../../workers/api/src/isoTimestamp';
import {
  resolveVulnerabilityJsonLdDates,
  toIsoUtc as toIsoUtcWeb,
} from '../../apps/web/app/lib/isoTimestamp';
import {
  buildAuthoritativeAdvisory,
  decodeStoredAnalysis,
  decodeStoredStructuredReport,
  projectVulnerabilityReportPublicRead,
  projectVulnerabilityReportRead,
  reportAnalysisAvailability,
} from '../../packages/intelligence/src/vulnerability/reportIntegrity';
import { buildVulnerabilityDto } from '../../packages/intelligence/src/vulnerability/dto';
import { computeClaimMetrics, verifyClaimMetricConsistency } from '../../packages/intelligence/src/sources/adapters';
import { loadRelatedNews } from '../../workers/api/src/newsroom';

const ISO_8601_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const apiSource = readFileSync(resolve(root, 'workers/api/src/index.ts'), 'utf8');
const pageSource = readFileSync(resolve(root, 'apps/web/app/intelligence/vulnerabilities/[id]/page.tsx'), 'utf8');

const detailStart = apiSource.indexOf('      // GET /api/v1/intelligence/:id');
const detailEnd = apiSource.indexOf('      // GET /api/v1/intelligence (Primary Feed', detailStart);
const detailBlock = apiSource.slice(detailStart, detailEnd);
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const transpiler = new Bun.Transpiler({ loader: 'ts' });

/** A legacy ingest event: SQLite datetimes, exactly as production stored them. */
const LEGACY_EVENT = {
  id: 'evt_cve_2026_85706',
  type: 'vulnerabilities',
  title: 'CVE-2026-85706 Out-of-bounds write',
  summary: 'Authoritative CISA KEV advisory for CVE-2026-85706',
  severity: 'HIGH',
  confidence: 0.82,
  status: 'VERIFIED',
  content_hash: 'synthetic',
  entities_json: JSON.stringify({ cves: ['CVE-2026-85706'] }),
  mitre_matrix: '[]',
  created_at: '2026-09-11 20:56:08',
  updated_at: '2026-09-11 20:56:08',
  first_seen_at: '2026-09-11 00:00:00',
  last_updated_at: '2026-09-11 20:56:08',
};

/** The canonical vulnerability row: already strict ISO, as production has it. */
const VERIFIED_VULN = {
  id: 'cve-2026-85706',
  cve_id: 'CVE-2026-85706',
  title: 'CVE-2026-85706 Out-of-bounds write',
  description: 'A verified out-of-bounds write in an affected product.',
  severity: 'HIGH',
  cvss_score: 8.1,
  cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
  is_exploited_in_wild: 1,
  kev_due_date: '2026-10-02',
  provenance_state: 'AUTHORITATIVE_VERIFIED',
  index_tier: 1,
  published_at: '2026-09-11T00:00:00Z',
  modified_at: '2026-10-01T10:00:00Z',
  created_at: '2026-09-11T00:00:00Z',
  updated_at: '2026-10-01T10:00:00Z',
};

function dbStub() {
  const all = async () => ({ results: [] as unknown[] });
  return {
    prepare(sql: string) {
      const first = async () => {
        if (sql.includes('FROM intelligence_reports')) return null;
        if (sql.includes('FROM intelligence_events')) return structuredClone(LEGACY_EVENT);
        if (sql.includes('FROM vulnerabilities')) return structuredClone(VERIFIED_VULN);
        return null;
      };
      return { bind: () => ({ first, all }), first, all };
    },
  };
}

/** Execute the real `/api/v1/intelligence/:id` cross-resolution branch. */
async function readLegacyDetailRoute() {
  const env = { DB: dbStub() };
  const body = transpiler.transformSync(`async function readRoute() {\n${detailBlock}\n}`);
  const route = new AsyncFunction(
    'path',
    'request',
    'env',
    'jsonResponse',
    'errorResponse',
    'decodeStoredAnalysis',
    'decodeStoredStructuredReport',
    'projectVulnerabilityReportRead',
    'projectVulnerabilityReportPublicRead',
    'reportAnalysisAvailability',
    'buildAuthoritativeAdvisory',
    'buildVulnerabilityDto',
    'loadRelatedNews',
    'computeClaimMetrics',
    'verifyClaimMetricConsistency',
    'parseStrategicBriefRecord',
    'toIsoUtc',
    `${body}\nreturn readRoute();`,
  );
  const response: Response = await route(
    '/api/v1/intelligence/CVE-2026-85706',
    new Request('http://localhost/api/v1/intelligence/CVE-2026-85706'),
    env,
    (value: unknown) => Response.json(value),
    (message: string, status = 400, code = 'BAD_REQUEST') => Response.json({ error: { code, message } }, { status }),
    decodeStoredAnalysis,
    decodeStoredStructuredReport,
    projectVulnerabilityReportRead,
    projectVulnerabilityReportPublicRead,
    reportAnalysisAvailability,
    buildAuthoritativeAdvisory,
    buildVulnerabilityDto,
    loadRelatedNews,
    computeClaimMetrics,
    verifyClaimMetricConsistency,
    () => null,
    toIsoUtc,
  );
  return { response, payload: (await response.json()) as { status: string; report: Record<string, any> } };
}

describe('PHASE 0.1 — legacy SQLite datetimes become strict ISO-8601 UTC', () => {
  it('normalises the legacy shapes without moving the instant', () => {
    const cases: Array<[string, string | null]> = [
      ['2026-09-11 20:56:08', '2026-09-11T20:56:08Z'],
      ['2026-09-11 00:00:00', '2026-09-11T00:00:00Z'],
      ['2026-09-11T20:56:08', '2026-09-11T20:56:08Z'],
      ['2026-09-11 20:56:08.250', '2026-09-11T20:56:08.250Z'],
      ['2026-09-11', '2026-09-11T00:00:00Z'],
      ['2026-09-11T00:00:00Z', '2026-09-11T00:00:00Z'],
      ['2026-09-11T00:00:00+00:00', '2026-09-11T00:00:00.000Z'],
      ['not-a-date', null],
      ['', null],
    ];
    for (const [input, expected] of cases) {
      expect(toIsoUtc(input)).toBe(expected);
      // The web render boundary applies the identical rule.
      expect(toIsoUtcWeb(input)).toBe(expected);
    }
    expect(toIsoUtc(null)).toBeNull();
    expect(toIsoUtc(undefined)).toBeNull();
  });

  it('serves a legacy intelligence_events row with strict ISO-8601 UTC timestamps', async () => {
    const { response, payload } = await readLegacyDetailRoute();
    expect(response.status).toBe(200);
    expect(payload.status).toBe('SUCCESS');
    const report = payload.report;
    expect(report.created_at).toBe('2026-09-11T20:56:08Z');
    expect(report.updated_at).toBe('2026-09-11T20:56:08Z');
    expect(report.first_seen_at).toBe('2026-09-11T00:00:00Z');
    expect(report.published_at).toBe('2026-09-11T00:00:00Z');
    for (const field of ['created_at', 'updated_at', 'first_seen_at', 'published_at']) {
      expect(report[field]).toMatch(ISO_8601_UTC);
      expect(String(report[field])).not.toContain(' ');
    }
  });

  it('renders JSON-LD datePublished from the advisory with ISO dateModified', async () => {
    const { payload } = await readLegacyDetailRoute();
    const report = payload.report;
    const dates = resolveVulnerabilityJsonLdDates({
      reportPublishedAt: report.published_at,
      reportModifiedAt: report.modified_at,
      advisoryPublishedAt: report.public_advisory?.published_at,
      advisorySourceModifiedAt: report.public_advisory?.source_modified_at,
    });
    expect(dates.datePublished).toBe('2026-09-11T00:00:00Z');
    expect(dates.datePublished).toMatch(ISO_8601_UTC);
    expect(dates.dateModified).toBe('2026-10-01T10:00:00Z');
    expect(dates.dateModified).toMatch(ISO_8601_UTC);
  });

  it('prefers the advisory publication date over a legacy event datetime', () => {
    const dates = resolveVulnerabilityJsonLdDates({
      reportPublishedAt: '2026-09-11 00:00:00',
      reportModifiedAt: null,
      advisoryPublishedAt: '2026-09-11T00:00:00Z',
      advisorySourceModifiedAt: null,
    });
    expect(dates.datePublished).toBe('2026-09-11T00:00:00Z');
    expect(dates.dateModified).toBe('2026-09-11T00:00:00Z');
  });

  it('the dossier page builds JSON-LD from the resolver, not from raw report timestamps', () => {
    expect(pageSource).toContain('resolveVulnerabilityJsonLdDates({');
    expect(pageSource).toContain('datePublished: jsonLdDates.datePublished,');
    expect(pageSource).toContain('dateModified: jsonLdDates.dateModified,');
    expect(pageSource).not.toContain('datePublished: report.published_at');
  });
});
