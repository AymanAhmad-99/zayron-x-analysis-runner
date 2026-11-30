/**
 * Phase 5A — keyless authoritative CTI enrichment (`CVE.org` + `OSV.dev`).
 *
 * WHY THIS MODULE EXISTS
 * The Phase 5A audit found the authoritative corpus stored a CVSS score with no
 * provider attribution, no CWE, no SSVC, and vendor/product only when NVD had
 * published a CPE. Two keyless sources already publish exactly those facts:
 *
 *   CVE.org   `https://cveawg.mitre.org/api/cve/{id}` (CVE JSON 5.x)
 *             → CNA `affected[]` (vendor, product, version/git ranges)
 *             → `CISA ADP Vulnrichment` container (CWE, CVSS, SSVC)
 *             → official references, including fix commits
 *   OSV.dev   `https://api.osv.dev/v1/vulns/{id}`
 *             → distro/package affected + fixed matrices
 *
 * HARD RULES
 *   - Fault tolerant: a source that is slow, unavailable or 404 degrades only its
 *     own fields. Enrichment never throws into the ingestion pass.
 *   - No fabrication: `poc_validation` is ALWAYS `NOT_VALIDATED` — we hold no
 *     authoritative validation record for any PoC. `public_poc_status` is
 *     `OBSERVED` only when a source-declared reference is tagged `Exploit` (or
 *     points at a known exploit index); absence in OUR keyless sources is
 *     `NOT_OBSERVED`, never "no PoC exists".
 *   - Attribution: every CVSS/CWE value keeps the provider that published it.
 *   - Bounded: two subrequests per CVE, hard timeout, and no retries.
 */

import { normalizeCweIds } from '../../../packages/intelligence/src/vulnerability/classification';
import { refreshVulnFlags } from './vulnFlags';

export interface CveReferenceRecord {
  url: string;
  source: string;
  tags: string[];
}

export interface EnrichmentPatch {
  vuln_status?: string | null;
  /** PHASE 16B — the real authoritative score, never dropped on the floor. */
  cvss_score?: number | null;
  cvss_vector?: string | null;
  cvss_severity?: string | null;
  epss_score?: number | null;
  epss_percentile?: number | null;
  published_at?: string | null;
  cwe_ids?: Array<{ id: string; source: string }>;
  references?: CveReferenceRecord[];
  cvss_source_provider?: string | null;
  cvss_source_type?: string | null;
  ssvc?: { exploitation: string | null; automatable: string | null; technical_impact: string | null; source: string; timestamp?: string | null } | null;
  public_poc_status?: 'OBSERVED' | 'NOT_OBSERVED';
  poc_references?: CveReferenceRecord[];
  affected_vendor?: string | null;
  affected_product?: string | null;
  affected_versions?: string[];
  fixed_versions?: string[];
  modified_at?: string | null;
}

export interface ParsedEnrichment {
  patch: EnrichmentPatch;
  /** Which source produced each fact, for the caller's structured log. */
  facts: string[];
}

export const CTI_ENRICHMENT_PARSER_VERSION = 'cti_enrichment.v3';
export const CISA_ADP_PROVIDER = 'CISA ADP — Vulnrichment';
export const CVE_ORG_ORIGIN = 'https://cveawg.mitre.org/api/cve';
export const OSV_VULN_ORIGIN = 'https://api.osv.dev/v1/vulns';
export const NVD_CVE_ORIGIN = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
export const FIRST_EPSS_ORIGIN = 'https://api.first.org/data/v1/epss';

/** v4.0 beats v3.1 beats v3.0, and a Primary metric beats a Secondary one. */
const METRIC_FIELDS = [
  { key: 'cvssV4_0', version: 4 },
  { key: 'cvssV3_1', version: 3.1 },
  { key: 'cvssV3_0', version: 3 },
] as const;

interface MetricChoice {
  score: number;
  vector: string | null;
  primary: boolean;
  version: number;
}

function bestMetric(metrics: any[], defaultPrimary = true): MetricChoice | null {
  const choices: MetricChoice[] = [];
  for (const metric of asArray(metrics)) {
    for (const field of METRIC_FIELDS) {
      const cvss = metric?.[field.key];
      const score = Number(cvss?.baseScore);
      if (!Number.isFinite(score)) continue;
      choices.push({
        score,
        vector: str(cvss?.vectorString),
        primary: metric?.type ? String(metric.type).toLowerCase() === 'primary' : defaultPrimary,
        version: field.version,
      });
    }
  }
  choices.sort((a, b) => (Number(b.primary) - Number(a.primary)) || (b.version - a.version) || (b.score - a.score));
  return choices[0] ?? null;
}

/** FIRST standard CVSS → qualitative band (impact only). */
export function cvssSeverity(score: number | null | undefined): string | null {
  if (typeof score !== 'number' || !Number.isFinite(score) || score < 0 || score > 10) return null;
  if (score >= 9) return 'CRITICAL';
  if (score >= 7) return 'HIGH';
  if (score >= 4) return 'MEDIUM';
  if (score > 0) return 'LOW';
  return 'NONE';
}
/** Keyless exploit indexes whose URL alone establishes public authoring. */
const POC_URL_HINTS = [/exploit-db\.com/i, /github\.com\/[^/]+\/[^/]*(?:poc|exploit)/i, /packetstormsecurity/i];

const asArray = (value: unknown): any[] => (Array.isArray(value) ? value : []);
const str = (value: unknown): string | null =>
  typeof value === 'string' && value.trim() ? value.trim() : null;

/** Provider label for a CVE 5.x container id/title. */
function adpProvider(contributor: any, title: unknown): string {
  const name = str(title) || str(contributor?.shortName) || str(contributor?.organization);
  if (name && /cisa/i.test(name)) return CISA_ADP_PROVIDER;
  return name || 'CNA';
}

function isExploitReference(ref: CveReferenceRecord): boolean {
  if (ref.tags.some((tag) => tag.toLowerCase() === 'exploit')) return true;
  return POC_URL_HINTS.some((pattern) => pattern.test(ref.url));
}

/**
 * CVE JSON 5.x → enrichment patch.
 *
 * `containers.cna` is the assigning CNA (authoritative for entity and range);
 * `containers.adp[]` carries the CISA Vulnrichment CVSS/CWE/SSVC. The two are
 * never merged silently: each fact keeps the provider that published it.
 */
export function parseCveOrgRecord(cveId: string, payload: any): ParsedEnrichment {
  const facts: string[] = [];
  const patch: EnrichmentPatch = {};
  const containers = payload?.containers || {};
  const cna = containers.cna || {};
  const metadata = payload?.cveMetadata || {};

  const cnaProvider = adpProvider(cna?.providerMetadata, 'CNA');
  const references: CveReferenceRecord[] = [];
  let vendor: string | null = null;
  let product: string | null = null;
  const affected = new Set<string>();
  const fixed = new Set<string>();

  for (const entry of asArray(cna?.affected)) {
    if (!vendor && str(entry?.vendor)) vendor = str(entry.vendor);
    if (!product && str(entry?.product)) product = str(entry.product);
    for (const version of asArray(entry?.versions)) {
      const status = String(version?.status || '').toLowerCase();
      const isAffected = status === '' || status === 'affected';
      const lessThan = str(version?.lessThan);
      const lessThanOrEqual = str(version?.lessThanOrEqual);
      const start = str(version?.version);
      const versionType = String(version?.versionType || '').toLowerCase();
      if (versionType === 'git' && lessThan) {
        // The CNA names the fix commit; record the commit range without inventing a URL.
        affected.add(`< commit ${lessThan.slice(0, 12)}`);
        continue;
      }
      if (!isAffected) continue;
      if (start && start !== '0') affected.add(`>= ${start}`);
      if (lessThan) { affected.add(`< ${lessThan}`); fixed.add(lessThan); }
      if (lessThanOrEqual) { affected.add(`<= ${lessThanOrEqual}`); fixed.add(lessThanOrEqual); }
    }
  }
  if (vendor) { patch.affected_vendor = vendor; facts.push('vendor:cna'); }
  if (product) { patch.affected_product = product; facts.push('product:cna'); }
  if (affected.size > 0) { patch.affected_versions = Array.from(affected).sort(); facts.push('affected_versions:cna'); }
  if (fixed.size > 0) { patch.fixed_versions = Array.from(fixed).sort(); facts.push('fixed_versions:cna'); }

  for (const ref of asArray(cna?.references)) {
    const url = str(ref?.url);
    if (!url) continue;
    references.push({ url, source: cnaProvider, tags: asArray(ref?.tags).map((tag) => String(tag)) });
  }
  for (const problem of asArray(cna?.problemTypes)) {
    for (const description of asArray(problem?.descriptions)) {
      const cwe = str(description?.cweId) || str(description?.description);
      if (cwe && /^CWE-\d+$/i.test(cwe)) {
        patch.cwe_ids = [...(patch.cwe_ids || []), { id: cwe.toUpperCase(), source: cnaProvider }];
        facts.push('cwe:cna');
      }
    }
  }

  // PHASE 16B — extract the real CVSS from CNA + ADP metrics instead of only
  // recording who published it. Primary defeats Secondary, v4.0 → v3.1 → v3.0.
  const cnaMetric = bestMetric(cna?.metrics);
  if (cnaMetric) {
    patch.cvss_score = cnaMetric.score;
    patch.cvss_vector = cnaMetric.vector;
    patch.cvss_severity = cvssSeverity(cnaMetric.score);
    patch.cvss_source_provider = cnaProvider;
    patch.cvss_source_type = cnaMetric.primary ? 'Primary' : 'Secondary';
    facts.push('cvss:cna');
  }

  // CISA ADP Vulnrichment — CVSS/CWE/SSVC with explicit provider attribution.
  for (const adp of asArray(containers.adp)) {
    const provider = adpProvider(adp?.providerMetadata, adp?.title);
    for (const ref of asArray(adp?.references)) {
      const url = str(ref?.url);
      if (url) references.push({ url, source: provider, tags: asArray(ref?.tags).map((tag) => String(tag)) });
    }
    for (const problem of asArray(adp?.problemTypes)) {
      for (const description of asArray(problem?.descriptions)) {
        const cwe = str(description?.cweId) || str(description?.description);
        if (cwe && /^CWE-\d+$/i.test(cwe)) {
          patch.cwe_ids = [...(patch.cwe_ids || []), { id: cwe.toUpperCase(), source: provider }];
          facts.push(`cwe:${provider}`);
        }
      }
    }
    // An ADP metric is secondary unless it explicitly declares `type: Primary`.
    const adpMetric = bestMetric(adp?.metrics, false);
    if (adpMetric && (patch.cvss_score === undefined || adpMetric.primary)) {
      patch.cvss_score = adpMetric.score;
      patch.cvss_vector = adpMetric.vector;
      patch.cvss_severity = cvssSeverity(adpMetric.score);
      patch.cvss_source_provider = provider;
      patch.cvss_source_type = adpMetric.primary ? 'Primary' : 'Secondary';
      facts.push(`cvss:${provider}`);
    }
    for (const metric of asArray(adp?.metrics)) {
      if (metric?.other && String(metric.other.type || '').toLowerCase() === 'ssvc') {
        const content = metric.other.content || {};
        // CISA ADP publishes SSVC options in TWO shapes: `{ name, value }` and
        // the object-keyed `{ "Exploitation": "none" }`. Both are accepted so a
        // real CISA container is never silently skipped.
        const readOption = (name: string): string | null => {
          const direct = str(content[name]);
          if (direct) return direct;
          const options = asArray(content.options);
          const keyed = options.find((item: any) => item && typeof item === 'object' && item[name] !== undefined);
          if (keyed) return str(keyed[name]);
          const named = options.find(
            (item: any) => String(item?.name || '').toLowerCase() === name.toLowerCase(),
          );
          return str(named?.value);
        };
        const ssvc = {
          exploitation: readOption('Exploitation'),
          automatable: readOption('Automatable'),
          technical_impact: readOption('Technical Impact'),
          source: provider,
          timestamp: str(content.timestamp),
        };
        if (ssvc.exploitation || ssvc.automatable || ssvc.technical_impact) {
          patch.ssvc = ssvc;
          facts.push(`ssvc:${provider}`);
        }
      }
    }
  }

  const modified = str(metadata.dateUpdated);
  if (modified && !Number.isNaN(new Date(modified).getTime())) patch.modified_at = new Date(modified).toISOString();

  if (references.length > 0) {
    // De-duplicate by URL, keeping the first (CNA) attribution.
    const seen = new Set<string>();
    patch.references = references.filter((ref) => {
      if (seen.has(ref.url)) return false;
      seen.add(ref.url);
      return true;
    });
    const poc = patch.references.filter(isExploitReference);
    patch.public_poc_status = poc.length > 0 ? 'OBSERVED' : 'NOT_OBSERVED';
    patch.poc_references = poc;
    facts.push(poc.length > 0 ? 'poc:observed' : 'poc:not_observed');
  }

  void cveId;
  return { patch, facts };
}

/**
 * OSV.dev → distro/package affected + fixed matrix.
 *
 * A CVE alias lookup can legitimately 404 (OSV indexes ecosystems, not every
 * CVE), so an empty parse is a normal outcome, not an error.
 */
export function parseOsvRecordPayload(cveId: string, payload: any): ParsedEnrichment {
  const facts: string[] = [];
  const patch: EnrichmentPatch = {};
  const references: CveReferenceRecord[] = [];
  const affected = new Set<string>();
  const fixed = new Set<string>();
  let product: string | null = null;
  let vendor: string | null = null;

  const aliases = asArray(payload?.aliases).map((alias) => String(alias).toUpperCase());
  const matches = String(payload?.id || '').toUpperCase() === cveId.toUpperCase() || aliases.includes(cveId.toUpperCase());
  if (!matches) return { patch, facts: ['osv:alias_mismatch'] };

  for (const entry of asArray(payload?.affected)) {
    const ecosystem = str(entry?.package?.ecosystem);
    const name = str(entry?.package?.name);
    if (name) { product = product || name; facts.push('product:osv'); }
    if (ecosystem) { vendor = vendor || ecosystem; facts.push('vendor:osv'); }
    for (const range of asArray(entry?.ranges)) {
      let introduced: string | null = null;
      for (const event of asArray(range?.events)) {
        if (str(event?.introduced)) introduced = str(event.introduced);
        if (str(event?.fixed)) {
          const version = str(event.fixed) as string;
          fixed.add(version);
          if (introduced && introduced !== '0') affected.add(`${introduced} to < ${version}`);
          else affected.add(`< ${version}`);
        }
      }
    }
  }
  if (vendor) patch.affected_vendor = vendor;
  if (product) patch.affected_product = product;
  if (affected.size > 0) patch.affected_versions = Array.from(affected).sort();
  if (fixed.size > 0) patch.fixed_versions = Array.from(fixed).sort();
  for (const ref of asArray(payload?.references)) {
    const url = str(ref?.url);
    if (url) references.push({ url, source: 'OSV.dev', tags: asArray(ref?.type).map((tag) => String(tag)) });
  }
  if (references.length > 0) {
    patch.references = references;
    const poc = references.filter(isExploitReference);
    patch.public_poc_status = poc.length > 0 ? 'OBSERVED' : 'NOT_OBSERVED';
    patch.poc_references = poc;
  }
  return { patch, facts: [...new Set(facts)] };
}

function dedupeBy<T>(left: T[], right: T[], keyOf: (row: T) => string): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  for (const row of [...left, ...right]) {
    const key = keyOf(row);
    if (key && seen.has(key)) continue;
    if (key) seen.add(key);
    out.push(row);
  }
  return out;
}

/** Merge patches left-to-right without letting an empty source erase a fact. */
export function mergeEnrichment(patches: EnrichmentPatch[]): EnrichmentPatch {
  const out: EnrichmentPatch = {};
  for (const patch of patches) {
    for (const [key, value] of Object.entries(patch) as Array<[keyof EnrichmentPatch, any]>) {
      if (value === null || value === undefined) continue;
      if (Array.isArray(value) && value.length === 0) continue;
      if (key === 'public_poc_status') {
        if (out.public_poc_status === 'OBSERVED') continue;
        out.public_poc_status = value;
        continue;
      }
      if (key === 'cwe_ids' || key === 'references' || key === 'poc_references') {
        const existing = (out[key] as any[] | undefined) || [];
        const merged = key === 'cwe_ids'
          ? dedupeBy(existing, value as any[], (row) => String(row?.id ?? '').toUpperCase())
          : dedupeBy(existing, value as any[], (row) => String(row?.url ?? ''));
        out[key] = merged as any;
        continue;
      }
      if (key === 'affected_versions' || key === 'fixed_versions') {
        const existing = (out[key] as string[] | undefined) || [];
        out[key] = [...new Set([...existing, ...(value as string[])])].sort() as any;
        continue;
      }
      // Preserve higher-precedence scalar metadata from earlier authoritative patches
      // (e.g., CNA vendor/product must not be overwritten by OSV package.ecosystem).
      if (
        (key === 'affected_vendor' ||
          key === 'affected_product' ||
          key === 'cvss_score' ||
          key === 'cvss_vector' ||
          key === 'cvss_severity' ||
          key === 'cvss_source_provider' ||
          key === 'cvss_source_type' ||
          key === 'published_at' ||
          key === 'modified_at') &&
        (out as any)[key]
      ) {
        continue;
      }
      (out as any)[key] = value;
    }
  }
  return out;
}

/**
 * NVD single-CVE payload → enrichment patch.
 *
 * A missing NVD score is the reason 122/123 KEV rows had no CVSS at all: the
 * earlier enrichment path read CVE.org/OSV only. NVD metrics are extracted with
 * the same Primary-first, v4.0 → v3.1 → v3.0 preference.
 */
export function parseNvdCvePayload(cveId: string, payload: any): ParsedEnrichment {
  const facts: string[] = [];
  const patch: EnrichmentPatch = {};
  const vuln = asArray(payload?.vulnerabilities)[0]?.cve;
  if (!vuln || String(vuln.id || '').toUpperCase() !== cveId.toUpperCase()) {
    return { patch, facts: ['nvd:not_found'] };
  }
  const metrics = vuln.metrics || {};
  const candidates = [
    ...asArray(metrics.cvssMetricV40).map((m: any) => ({ ...m, type: m?.type, cvss: m?.cvssData })),
    ...asArray(metrics.cvssMetricV31).map((m: any) => ({ ...m, type: m?.type, cvss: m?.cvssData })),
    ...asArray(metrics.cvssMetricV30).map((m: any) => ({ ...m, type: m?.type, cvss: m?.cvssData })),
  ];
  const ranked = candidates
    .map((m: any) => ({
      score: Number(m?.cvss?.baseScore),
      vector: str(m?.cvss?.vectorString),
      severity: str(m?.cvss?.baseSeverity) || str(m?.baseSeverity),
      primary: String(m?.type || '').toLowerCase() === 'primary',
      version: m?.cvss?.version ? Number(m.cvss.version) : 3.1,
    }))
    .filter((m) => Number.isFinite(m.score));
  ranked.sort((a, b) => (Number(b.primary) - Number(a.primary)) || (b.version - a.version));
  const metric = ranked[0];
  if (metric) {
    patch.cvss_score = metric.score;
    patch.cvss_vector = metric.vector;
    patch.cvss_severity = cvssSeverity(metric.score) || metric.severity;
    patch.cvss_source_provider = 'NVD';
    patch.cvss_source_type = metric.primary ? 'Primary' : 'Secondary';
    facts.push('cvss:nvd');
  }
  const cwes: Array<{ id: string; source: string }> = [];
  for (const weakness of asArray(vuln.weaknesses)) {
    for (const description of asArray(weakness?.description)) {
      const cwe = str(description?.value);
      if (cwe && /^CWE-\d+$/i.test(cwe)) cwes.push({ id: cwe.toUpperCase(), source: 'NVD' });
    }
  }
  if (cwes.length) { patch.cwe_ids = cwes; facts.push('cwe:nvd'); }
  const refs: CveReferenceRecord[] = [];
  for (const ref of asArray(vuln.references)) {
    const url = str(ref?.url);
    if (!url) continue;
    refs.push({ url, source: 'NVD', tags: asArray(ref?.tags).map((tag) => String(tag)) });
  }
  if (refs.length) { patch.references = refs; facts.push('references:nvd'); }
  const published = str(vuln.published);
  if (published && !Number.isNaN(new Date(published).getTime())) patch.published_at = new Date(published).toISOString();
  const modified = str(vuln.lastModified);
  if (modified && !Number.isNaN(new Date(modified).getTime())) patch.modified_at = new Date(modified).toISOString();
  return { patch, facts };
}

/** FIRST EPSS payload → probability + percentile for one CVE. */
export function parseEpssResponse(cveId: string, payload: any): { epss_score: number | null; epss_percentile: number | null } {
  const rows = asArray(payload?.data);
  const row = rows.find((entry: any) => String(entry?.cve || '').toUpperCase() === cveId.toUpperCase());
  if (!row) return { epss_score: null, epss_percentile: null };
  const score = Number(row.epss);
  const percentile = Number(row.percentile);
  return {
    epss_score: Number.isFinite(score) && score >= 0 && score <= 1 ? score : null,
    epss_percentile: Number.isFinite(percentile) && percentile >= 0 && percentile <= 1 ? percentile : null,
  };
}

async function sha256Hex(value: string): Promise<string> {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function fetchJsonBounded(
  url: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  headers: Record<string, string> = {},
): Promise<{ status: number; payload: any | null }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchFn(url, { headers: { accept: 'application/json', ...headers }, signal: controller.signal });
    if (!response.ok) return { status: response.status, payload: null };
    return { status: response.status, payload: await response.json().catch(() => null) };
  } catch {
    return { status: 0, payload: null };
  } finally {
    clearTimeout(timer);
  }
}

import { recordMetricPoint, structuredLog, type AnalyticsEngineDatasetLike } from '@zayron/intelligence';

export interface EnrichmentEnv {
  DB: any;
  /** Optional NVD key — raises the public rate limit, never required. */
  NVD_API_KEY?: string;
  /** PHASE 16D — optional WAE dataset; strictly fail-open. */
  METRICS?: AnalyticsEngineDatasetLike;
}

/**
 * PHASE 16B — the missing-CVSS queue selector.
 *
 * KEV/EPSS priority orders the queue so an exploited, widely-probable CVE is
 * scored before a long tail of unscored rows. The queue never elevates
 * severity; it only schedules the authoritative score lookup.
 */
export const SELECT_MISSING_CVSS_SQL = `
SELECT cve_id
  FROM vulnerabilities
 WHERE cvss_score IS NULL
   AND cve_id LIKE 'CVE-%'
 ORDER BY COALESCE(is_exploited_in_wild, 0) DESC, COALESCE(epss_score, 0) DESC, cve_id ASC
 LIMIT ?`;

export async function selectCvesMissingCvss(env: EnrichmentEnv, limit = 25): Promise<string[]> {
  const bounded = Math.max(1, Math.min(Number(limit) || 25, 100));
  const rows = await env.DB.prepare(SELECT_MISSING_CVSS_SQL).bind(bounded).all()
    .catch(() => ({ results: [] as Array<{ cve_id?: string }> })) as { results?: Array<{ cve_id?: string }> };
  return (rows.results || [])
    .map((row) => String(row.cve_id || '').trim().toUpperCase())
    .filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id));
}

export interface CtiEnrichmentSummary {
  considered: number;
  enriched: number;
  facts: Record<string, number>;
  errors: string[];
  cves: string[];
}

const ENRICHMENT_UPDATE_SQL = `
UPDATE vulnerabilities SET
  affected_vendor = COALESCE(NULLIF(vulnerabilities.affected_vendor, ''), ?),
  affected_product = COALESCE(NULLIF(vulnerabilities.affected_product, ''), ?),
  affected_versions_json = CASE WHEN ? IN ('', '[]') THEN affected_versions_json ELSE ? END,
  fixed_versions_json = CASE WHEN ? IN ('', '[]') THEN fixed_versions_json ELSE ? END,
  cwe_ids_json = CASE WHEN ? IN ('', '[]') THEN cwe_ids_json ELSE ? END,
  references_json = CASE WHEN ? IN ('', '[]') THEN references_json ELSE ? END,
  cvss_source_provider = COALESCE(?, cvss_source_provider),
  cvss_source_type = COALESCE(?, cvss_source_type),
  ssvc_json = COALESCE(?, ssvc_json),
  public_poc_status = CASE WHEN public_poc_status = 'OBSERVED' THEN 'OBSERVED' ELSE COALESCE(?, 'NOT_OBSERVED') END,
  -- Preserve VALIDATED if an authoritative validation record exists; otherwise default to NOT_VALIDATED.
  poc_validation = CASE WHEN vulnerabilities.poc_validation = 'VALIDATED' THEN 'VALIDATED' ELSE COALESCE(vulnerabilities.poc_validation, 'NOT_VALIDATED') END,
  poc_references_json = CASE WHEN ? IN ('', '[]') THEN poc_references_json ELSE ? END,
  cvss_score = COALESCE(?, cvss_score),
  cvss_vector = COALESCE(?, cvss_vector),
  -- Severity is impact only: the CVSS band, never a KEV/EPSS elevation.
  severity = CASE WHEN COALESCE(?, '') <> '' THEN ? ELSE severity END,
  epss_score = COALESCE(?, epss_score),
  epss_percentile = COALESCE(?, epss_percentile),
  published_at = CASE
    -- PHASE 16D.3 — an authoritative NVD/CVE.org published timestamp always
    -- upgrades a NULL, empty, malformed or KEV midnight-fallback value.
    WHEN vulnerabilities.published_at IS NULL
      OR TRIM(vulnerabilities.published_at) = ''
      OR vulnerabilities.published_at NOT GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*'
      OR (vulnerabilities.published_at GLOB '*T00:00:00Z' AND ? IS NOT NULL)
    THEN COALESCE(?, vulnerabilities.published_at)
    ELSE vulnerabilities.published_at END,
  in_the_wild_exploitation = CASE WHEN COALESCE(is_exploited_in_wild, 0) = 1 THEN 'CONFIRMED' ELSE COALESCE(in_the_wild_exploitation, 'UNKNOWN') END,
  modified_at = COALESCE(?, modified_at),
  last_checked_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
  updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
WHERE cve_id = ?
`;

const SOURCE_RECORD_SQL = `
INSERT INTO vulnerability_source_records (
  source_id, source_record_id, source_url, raw_payload, content_hash, fetched_at,
  parser_version, ingestion_status
) VALUES (?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?, 'INGESTED')
ON CONFLICT(source_id, source_record_id) DO UPDATE SET
  source_url = excluded.source_url,
  raw_payload = excluded.raw_payload,
  content_hash = excluded.content_hash,
  fetched_at = excluded.fetched_at,
  parser_version = excluded.parser_version,
  ingestion_status = excluded.ingestion_status
`;

/** Persist one normalized raw snapshot (idempotent on source identity). */
async function storeSourceRecord(
  env: EnrichmentEnv,
  sourceId: string,
  sourceRecordId: string,
  sourceUrl: string,
  payload: unknown,
): Promise<void> {
  const raw = JSON.stringify(payload).slice(0, 200_000);
  const hash = await sha256Hex(raw);
  await env.DB.prepare(SOURCE_RECORD_SQL)
    .bind(sourceId, sourceRecordId, sourceUrl, raw, hash, CTI_ENRICHMENT_PARSER_VERSION)
    .run();
}

/**
 * Enrich ONE CVE from the keyless authorities.
 *
 * Order matters: CVE.org is authoritative for the entity and the CISA ADP
 * attribution, OSV adds the package/distro matrix. Neither call is retried and
 * neither can fail the caller.
 */
export async function enrichOneCve(
  env: EnrichmentEnv,
  cveId: string,
  options: { fetchFn?: typeof fetch; timeoutMs?: number; persistSnapshots?: boolean; nvdApiKey?: string } = {},
): Promise<{ status: 'ENRICHED' | 'NO_SOURCE_DATA' | 'FAILED'; patch: EnrichmentPatch; facts: string[]; errors: string[] }> {
  const fetchFn = options.fetchFn || fetch;
  const timeoutMs = options.timeoutMs ?? 8_000;
  const persist = options.persistSnapshots !== false;
  const errors: string[] = [];
  const patches: EnrichmentPatch[] = [];
  const facts: string[] = [];

  const cveUrl = `${CVE_ORG_ORIGIN}/${encodeURIComponent(cveId)}`;
  const cveOrg = await fetchJsonBounded(cveUrl, fetchFn, timeoutMs);
  if (cveOrg.payload) {
    const parsed = parseCveOrgRecord(cveId, cveOrg.payload);
    patches.push(parsed.patch);
    facts.push(...parsed.facts);
    if (persist) {
      await storeSourceRecord(env, 'cve-program', cveId, cveUrl, cveOrg.payload)
        .catch((error: unknown) => { errors.push(`SNAPSHOT_FAILED:cve-program:${String((error as Error)?.message || error).slice(0, 120)}`); });
    }
  } else {
    errors.push(`CVE_ORG_HTTP_${cveOrg.status || 'TRANSPORT'}`);
  }

  const osvUrl = `${OSV_VULN_ORIGIN}/${encodeURIComponent(cveId)}`;
  const osv = await fetchJsonBounded(osvUrl, fetchFn, timeoutMs);
  if (osv.payload) {
    const parsed = parseOsvRecordPayload(cveId, osv.payload);
    patches.push(parsed.patch);
    facts.push(...parsed.facts);
    if (persist) {
      await storeSourceRecord(env, 'osv', cveId, osvUrl, osv.payload)
        .catch((error: unknown) => { errors.push(`SNAPSHOT_FAILED:osv:${String((error as Error)?.message || error).slice(0, 120)}`); });
    }
  } else if (osv.status !== 404) {
    errors.push(`OSV_HTTP_${osv.status || 'TRANSPORT'}`);
  }

  // NVD is the second authoritative CVSS/CWE publisher. It is fetched only after
  // CVE.org, so the CNA/ADP metric always wins over an NVD-secondary metric.
  const nvdUrl = `${NVD_CVE_ORIGIN}?cveId=${encodeURIComponent(cveId)}`;
  const nvdHeaders: Record<string, string> = options.nvdApiKey ? { apiKey: options.nvdApiKey } : {};
  const nvd = await fetchJsonBounded(nvdUrl, fetchFn, timeoutMs, nvdHeaders);
  if (nvd.payload) {
    const parsed = parseNvdCvePayload(cveId, nvd.payload);
    patches.push(parsed.patch);
    facts.push(...parsed.facts);
    if (persist) {
      await storeSourceRecord(env, 'nvd-api', cveId, nvdUrl, nvd.payload)
        .catch((error: unknown) => { errors.push(`SNAPSHOT_FAILED:nvd:${String((error as Error)?.message || error).slice(0, 120)}`); });
    }
  } else if (nvd.status !== 404) {
    errors.push(`NVD_HTTP_${nvd.status || 'TRANSPORT'}`);
  }

  // FIRST EPSS is probability data, not severity: it is stored as a fact and is
  // never allowed to raise the CVSS band.
  const epssUrl = `${FIRST_EPSS_ORIGIN}?cve=${encodeURIComponent(cveId)}`;
  const epss = await fetchJsonBounded(epssUrl, fetchFn, timeoutMs);
  if (epss.payload) {
    const parsed = parseEpssResponse(cveId, epss.payload);
    if (parsed.epss_score !== null) {
      patches.push({ epss_score: parsed.epss_score, epss_percentile: parsed.epss_percentile });
      facts.push('epss:first');
    }
    if (persist) {
      await storeSourceRecord(env, 'first-epss', cveId, epssUrl, epss.payload)
        .catch((error: unknown) => { errors.push(`SNAPSHOT_FAILED:epss:${String((error as Error)?.message || error).slice(0, 120)}`); });
    }
  } else if (epss.status !== 404) {
    errors.push(`EPSS_HTTP_${epss.status || 'TRANSPORT'}`);
  }

  const patch = mergeEnrichment(patches);
  if (Object.keys(patch).length === 0) return { status: 'NO_SOURCE_DATA', patch, facts, errors };

  try {
    const affected = JSON.stringify(patch.affected_versions || []);
    const fixed = JSON.stringify(patch.fixed_versions || []);
    const cwe = JSON.stringify(normalizeCweIds(patch.cwe_ids || []));
    const refs = JSON.stringify(patch.references || []);
    const pocRefs = JSON.stringify(patch.poc_references || []);
    const ssvc = patch.ssvc ? JSON.stringify(patch.ssvc) : null;
    await env.DB.prepare(ENRICHMENT_UPDATE_SQL).bind(
      patch.affected_vendor ?? null,
      patch.affected_product ?? null,
      affected, affected,
      fixed, fixed,
      cwe, cwe,
      refs, refs,
      patch.cvss_source_provider ?? null,
      patch.cvss_source_type ?? null,
      ssvc,
      patch.public_poc_status ?? null,
      pocRefs, pocRefs,
      patch.cvss_score ?? null,
      patch.cvss_vector ?? null,
      patch.cvss_severity ?? null,
      patch.cvss_severity ?? null,
      patch.epss_score ?? null,
      patch.epss_percentile ?? null,
      patch.published_at ?? null,
      patch.published_at ?? null,
      patch.modified_at ?? null,
      cveId,
    ).run();
    // PHASE 16D — enrichment never promotes by itself; the strict tier rule
    // re-derives Tier 1 from AUTHORITATIVE_VERIFIED + 2+ authority signals.
    await refreshVulnFlags(env.DB, [cveId]);
  } catch (error) {
    return { status: 'FAILED', patch, facts, errors: [...errors, `UPDATE_FAILED:${String((error as Error)?.message || error).slice(0, 140)}`] };
  }

  return { status: 'ENRICHED', patch, facts, errors };
}

/**
 * Bounded enrichment pass over an explicit CVE list (the same list the pulse
 * just ingested). One CVE never aborts the pass.
 */
export async function runCtiEnrichmentPass(
  env: EnrichmentEnv,
  cveIds: string[],
  options: { fetchFn?: typeof fetch; timeoutMs?: number; limit?: number; nvdApiKey?: string } = {},
): Promise<CtiEnrichmentSummary> {
  const summary: CtiEnrichmentSummary = { considered: 0, enriched: 0, facts: {}, errors: [], cves: [] };
  const limit = Math.max(1, Math.min(options.limit ?? cveIds.length, cveIds.length || 1));
  const unique = [...new Set(cveIds.map((id) => String(id).toUpperCase()))].slice(0, limit);
  summary.considered = unique.length;

  for (const cveId of unique) {
    const startedAt = Date.now();
    const outcome = await enrichOneCve(env, cveId, options);
    const durationMs = Date.now() - startedAt;
    structuredLog((line) => console.info(line), {
      traceId: `enrich:${cveId}:${startedAt}`,
      cveId,
      stage: "cti_enrichment",
      status: outcome.status,
      durationMs,
    });
    recordMetricPoint(env.METRICS, {
      kind: "pipeline",
      pipeline: "cti_enrichment",
      stage: "enrich_cve",
      outcome: outcome.status === "FAILED" ? "ERROR" : outcome.status === "ENRICHED" ? "OK" : "UNMODIFIED",
      item_count: 1,
      duration_ms: durationMs,
    });
    for (const fact of outcome.facts) summary.facts[fact] = (summary.facts[fact] || 0) + 1;
    if (outcome.errors.length > 0) summary.errors.push(...outcome.errors.map((error) => `${cveId}:${error}`));
    if (outcome.status === 'ENRICHED') {
      summary.enriched += 1;
      summary.cves.push(cveId);
    }
  }
  return summary;
}
