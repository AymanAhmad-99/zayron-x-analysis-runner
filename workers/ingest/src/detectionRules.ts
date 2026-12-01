/**
 * PHASE 7C — Sigma / Nuclei detection coverage sync.
 *
 * TWO GitHub metadata requests maximum (one tree listing per repository), at
 * most once every 24 hours, and nothing is downloaded or executed. The result is
 * an index of rule FILES that actually exist upstream, so the UI can offer a
 * direct link and a copyable rule id without ever inventing a rule.
 *
 * Fail-closed: a GitHub rate limit (60/hr unauthenticated), a missing `tree`, or
 * a malformed path simply writes nothing and reports the failure.
 */

import type { Budget } from './iocIngest';
import { refreshVulnFlags } from './vulnFlags';

export const NUCLEI_TREE =
  'https://api.github.com/repos/projectdiscovery/nuclei-templates/git/trees/main?recursive=1';
// SigmaHQ/sigma still defaults to `master`; the tree API 404s on `main`.
export const SIGMA_TREE = 'https://api.github.com/repos/SigmaHQ/sigma/git/trees/master?recursive=1';

export const NUCLEI_REPO = 'projectdiscovery/nuclei-templates';
export const SIGMA_REPO = 'SigmaHQ/sigma';

export const SIGMA_FAMILIES = [
  'qakbot',
  'emotet',
  'lumma',
  'asynctat',
  'asyncrat',
  'redline',
  'cobaltstrike',
  'cobalt_strike',
  // PHASE 7.3 — families ingested from the live keyless C2 feeds. A keyword is
  // only ever a FILENAME match against SigmaHQ's tree; no rule is invented.
  'sliver',
  'havoc',
  'bruteratel',
  'brute_ratel',
  'metasploit',
] as const;

/** Canonical family labels a Sigma filename keyword maps onto. */
export const FAMILY_LABELS: Record<string, string> = {
  qakbot: 'QakBot',
  emotet: 'Emotet',
  lumma: 'Lumma',
  asynctat: 'AsyncRAT',
  asyncrat: 'AsyncRAT',
  redline: 'RedLine',
  cobaltstrike: 'Cobalt Strike',
  cobalt_strike: 'Cobalt Strike',
  sliver: 'Sliver',
  havoc: 'Havoc',
  bruteratel: 'Brute Ratel',
  brute_ratel: 'Brute Ratel',
  metasploit: 'Metasploit',
};

/** Hard caps so one free-tier tick can never write an unbounded index. */
const MAX_NUCLEI_RULES = 1200;
const MAX_SIGMA_RULES = 400;
const SYNC_TTL_MS = 24 * 60 * 60 * 1000;

export interface DetectionRuleWrite {
  id: string;
  source: 'nuclei' | 'sigma';
  rule_id: string;
  kind: 'cve' | 'family';
  match_key: string;
  name: string;
  path: string;
  severity: string | null;
  repo: string;
  url: string;
}

interface TreeEntry {
  path?: string;
  type?: string;
}

/** GitHub tree payload → entries, tolerating a truncated/absent tree. */
export function treeEntries(payload: unknown): TreeEntry[] {
  const tree = (payload as { tree?: unknown })?.tree;
  return Array.isArray(tree) ? (tree as TreeEntry[]) : [];
}

export interface NucleiSelectionOptions {
  max?: number;
  minYear?: number;
  /** CVEs already held in D1 — the catalog we actually serve. */
  catalogCves?: Iterable<string>;
  /** Catalog CVEs CISA lists as exploited in the wild. */
  kevCves?: Iterable<string>;
}

/** `CVE-2021-44228` → 2021; anything else → 0. */
function cveYear(cve: string): number {
  const year = Number(String(cve).slice(4, 8));
  return Number.isFinite(year) ? year : 0;
}

/**
 * Nuclei CVE templates live at `http/cves/<year>/CVE-<year>-<id>.yaml`.
 * Only paths that name a real CVE become rows.
 *
 * PHASE 17.05 — RELEVANCE FIRST. The old cap truncated the upstream tree in
 * path/alphabetical order, so 2021+2022 consumed 1,121 of 1,200 slots and 2026
 * kept 7 rules for the whole live catalog. Selection is now ordered by what the
 * D1 catalog can actually use:
 *   1. CVE present in `vulnerabilities` AND CISA KEV (highest operational value)
 *   2. CVE present in `vulnerabilities`
 *   3. everything else, newest year first (2026 → 2025 → …)
 * Within a tier, the newest year wins and the CVE id breaks ties deterministically.
 */
export function parseNucleiCveTemplates(
  entries: TreeEntry[],
  options: NucleiSelectionOptions = {},
): DetectionRuleWrite[] {
  const max = options.max ?? MAX_NUCLEI_RULES;
  const minYear = options.minYear ?? 2021;
  const kev = new Set(Array.from(options.kevCves ?? []).map((id) => String(id).trim().toUpperCase()));
  const catalog = new Set(Array.from(options.catalogCves ?? []).map((id) => String(id).trim().toUpperCase()));
  const candidates: Array<{ rule: DetectionRuleWrite; tier: number; year: number }> = [];
  const seen = new Set<string>();

  for (const entry of entries) {
    const path = String(entry?.path || '');
    if (!/\.ya?ml$/i.test(path)) continue;
    if (!/cves?\//i.test(path)) continue;
    const match = /(CVE-\d{4}-\d{4,})\.ya?ml$/i.exec(path);
    if (!match) continue;
    const cve = match[1].toUpperCase();
    const year = cveYear(cve);
    if (year > 0 && year < minYear) continue;
    if (seen.has(cve)) continue;
    seen.add(cve);
    const ruleId = path.split('/').pop()!.replace(/\.ya?ml$/i, '');
    candidates.push({
      tier: kev.has(cve) ? 0 : catalog.has(cve) ? 1 : 2,
      year,
      rule: {
        id: `nuclei:${path}`,
        source: 'nuclei',
        rule_id: ruleId,
        kind: 'cve',
        match_key: cve,
        name: `${ruleId} (Nuclei template)`,
        path,
        severity: null,
        repo: NUCLEI_REPO,
        url: `https://github.com/${NUCLEI_REPO}/blob/main/${path}`,
      },
    });
  }

  candidates.sort((a, b) =>
    a.tier - b.tier
    || b.year - a.year
    || a.rule.match_key.localeCompare(b.rule.match_key),
  );
  return candidates.slice(0, Math.max(0, max)).map((candidate) => candidate.rule);
}

/** Which canonical family (if any) a Sigma filename mentions. */
export function matchSigmaFamily(path: string): string | null {
  const name = String(path || '').toLowerCase();
  for (const keyword of SIGMA_FAMILIES) {
    if (name.includes(keyword)) return FAMILY_LABELS[keyword] ?? keyword;
  }
  return null;
}

/**
 * Sigma rules are named `..._<threat>_...yml`. A rule file becomes a row only
 * when its own name names a tracked family — never by guessing a TTP mapping.
 */
export function parseSigmaFamilyRules(entries: TreeEntry[], options: { max?: number } = {}): DetectionRuleWrite[] {
  const max = options.max ?? MAX_SIGMA_RULES;
  const out: DetectionRuleWrite[] = [];
  for (const entry of entries) {
    const path = String(entry?.path || '');
    if (!/^rules\/.*\.ya?ml$/i.test(path)) continue;
    if (/\/deprecated\//i.test(path)) continue;
    const family = matchSigmaFamily(path);
    if (!family) continue;
    const ruleId = path.split('/').pop()!.replace(/\.ya?ml$/i, '');
    out.push({
      id: `sigma:${path}`,
      source: 'sigma',
      rule_id: ruleId,
      kind: 'family',
      match_key: family.toLowerCase(),
      name: `${family}: ${ruleId}`,
      path,
      severity: null,
      repo: SIGMA_REPO,
      url: `https://github.com/${SIGMA_REPO}/blob/master/${path}`,
    });
    if (out.length >= max) break;
  }
  return out;
}

/**
 * Staggered cadence guard.
 *
 * The IOC pass shares one Worker invocation with the executive wire and the
 * authoritative pulse, so it runs only in the first slot of each 8-hour block
 * (00:xx, 08:xx, 16:xx UTC) — three times a day, minutes away from every other
 * heavy pass.
 */
/**
 * PHASE 7D — COLLISION GUARD. The IOC ingest pass runs at **:20** of every 8th
 * UTC hour (`00:20`, `08:20`, `16:20`), never on the `:00` Telegram/NVD slot and
 * never on a `:40` wire slot, so no invocation pays for both a full ingest pass
 * and a post.
 */
export function isIocIngestSlot(when: Date = new Date(), slotHours = 8): boolean {
  const hour = when.getUTCHours();
  const minute = when.getUTCMinutes();
  return minute === 20 && hour % Math.max(1, slotHours) === 0;
}

export interface DetectionSyncResult {
  status: 'OK' | 'SKIPPED' | 'FAILED';
  reason?: string;
  subrequests: number;
  nuclei: number;
  sigma: number;
  written: number;
  pruned?: number;
  catalogMatched?: number;
  fetchErrors?: string[];
}

function chunk<T>(items: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

export async function syncDetectionRules(
  env: { DB: D1Database },
  options: { budget?: Budget; now?: number; force?: boolean } = {},
): Promise<DetectionSyncResult> {
  const now = options.now ?? Date.now();
  const budget = options.budget;

  try {
    const last = await env.DB.prepare(
      `SELECT MAX(synced_at) AS last_at FROM detection_rules`,
    ).first<{ last_at: string | null }>();
    const lastAt = last?.last_at ? Date.parse(last.last_at.endsWith('Z') ? last.last_at : `${last.last_at.replace(' ', 'T')}Z`) : NaN;
    if (!options.force && Number.isFinite(lastAt) && now - lastAt < SYNC_TTL_MS) {
      // PHASE 17.07 — self-heal once when an older sync populated detection_rules
      // primarily with un-cataloged legacy CVEs (< 50 catalog matches).
      let staleUncataloged = false;
      try {
        const health = await env.DB.prepare(
          `SELECT COUNT(*) AS total_nuclei,
                  SUM(CASE WHEN EXISTS (SELECT 1 FROM vulnerabilities v WHERE v.cve_id = d.match_key) THEN 1 ELSE 0 END) AS matched_nuclei
             FROM detection_rules d
            WHERE d.source = 'nuclei' AND d.kind = 'cve'`,
        ).first<{ total_nuclei: number | null; matched_nuclei: number | null }>();
        const totalNuclei = Number(health?.total_nuclei ?? 0);
        const matchedNuclei = Number(health?.matched_nuclei ?? 0);
        if (totalNuclei > 0 && matchedNuclei < Math.min(totalNuclei, 50)) {
          staleUncataloged = true;
        }
      } catch {
        // Ignore if minimal schema lacks vulnerabilities table; preserve TTL skip.
      }
      if (!staleUncataloged) {
        return { status: 'SKIPPED', reason: 'FRESH_CACHE', subrequests: 0, nuclei: 0, sigma: 0, written: 0 };
      }
    }
  } catch {
    // A missing table (migration not applied yet) is not a reason to fail the
    // whole IOC pass; the sync below will report the real error.
  }

  let subrequests = 0;

  // PHASE 17.05 — the catalog the templates are matched against. One read, no
  // per-template query; a missing column/table simply means no prioritisation.
  let catalogCves: string[] = [];
  let kevCves: string[] = [];
  try {
    const rows = await env.DB.prepare(
      `SELECT cve_id, is_exploited_in_wild FROM vulnerabilities LIMIT 20000`,
    ).all<{ cve_id: string; is_exploited_in_wild: number | null }>();
    const results = (rows as { results?: Array<{ cve_id: string; is_exploited_in_wild: number | null }> }).results ?? [];
    catalogCves = results.map((row) => String(row.cve_id || '').toUpperCase()).filter(Boolean);
    kevCves = results.filter((row) => Number(row.is_exploited_in_wild) === 1).map((row) => String(row.cve_id || '').toUpperCase());
  } catch {
    // Prioritisation is an optimisation; unprioritised selection still works.
  }

  let nucleiParsed: DetectionRuleWrite[] | null = null;
  let sigmaParsed: DetectionRuleWrite[] | null = null;
  const fetchErrors: string[] = [];

  for (const [label, url] of [
    ['nuclei', NUCLEI_TREE],
    ['sigma', SIGMA_TREE],
  ] as const) {
    if (budget && !budget.spend()) break;
    subrequests += 1;
    try {
      const response = await fetch(url, {
        headers: {
          accept: 'application/vnd.github+json',
          'user-agent': 'zayron-x-detection-sync/1.0',
          'x-github-api-version': '2022-11-28',
        },
      });
      if (!response.ok) {
        const errCode = `${label}:HTTP_${response.status}`;
        fetchErrors.push(errCode);
        console.warn(JSON.stringify({
          type: 'DETECTION_SYNC_HTTP_ERROR',
          source: label,
          status: response.status,
          rate_limit_remaining: response.headers.get('x-ratelimit-remaining'),
        }));
        continue;
      }
      const entries = treeEntries(await response.json());
      if (label === 'nuclei') {
        nucleiParsed = parseNucleiCveTemplates(entries, { catalogCves, kevCves });
      } else {
        sigmaParsed = parseSigmaFamilyRules(entries);
      }
    } catch (error) {
      // One repository failing must not lose or prune the other's results.
      fetchErrors.push(`${label}:FETCH_ERROR:${String((error as Error)?.message || error).slice(0, 80)}`);
      continue;
    }
  }

  const rules: DetectionRuleWrite[] = [
    ...(nucleiParsed ?? []),
    ...(sigmaParsed ?? []),
  ];

  if (rules.length === 0) {
    return {
      status: 'FAILED',
      reason: fetchErrors.length > 0 ? fetchErrors.join(';') : 'NO_RULES_PARSED',
      subrequests,
      nuclei: 0,
      sigma: 0,
      written: 0,
      pruned: 0,
      catalogMatched: 0,
      fetchErrors,
    };
  }

  // PHASE 17.07 — Fail-closed pruning per successfully parsed source:
  // remove stale rows no longer in the top catalog-prioritised selection
  // (e.g. old 2021/2022 non-catalog templates) while never pruning a source whose
  // upstream fetch failed or parsed 0 rules.
  const affectedCves = new Set<string>(
    rules.filter((rule) => rule.kind === 'cve').map((rule) => rule.match_key.toUpperCase()),
  );
  let pruned = 0;
  for (const [source, parsed] of [
    ['nuclei', nucleiParsed],
    ['sigma', sigmaParsed],
  ] as const) {
    if (!parsed || parsed.length === 0) continue;
    try {
      const existing = await env.DB.prepare(
        `SELECT id, kind, match_key FROM detection_rules WHERE source = ?`,
      ).bind(source).all<{ id: string; kind: string; match_key: string }>();
      const existingRows = (existing as { results?: Array<{ id: string; kind: string; match_key: string }> }).results ?? [];
      const keepIds = new Set(parsed.map((r) => r.id));
      const stale = existingRows.filter((row) => !keepIds.has(row.id));
      if (stale.length > 0) {
        for (const row of stale) {
          if (row.kind === 'cve' && row.match_key) {
            affectedCves.add(String(row.match_key).toUpperCase());
          }
        }
        const deleteStmts = chunk(stale.map((r) => r.id), 50).map((idBatch) => {
          const placeholders = idBatch.map(() => '?').join(', ');
          return env.DB.prepare(
            `DELETE FROM detection_rules WHERE id IN (${placeholders})`,
          ).bind(...idBatch);
        });
        for (const stmtBatch of chunk(deleteStmts, 25)) {
          await env.DB.batch(stmtBatch);
        }
        pruned += stale.length;
      }
    } catch {
      // Minimal test mocks that only handle upserts stay unaffected.
    }
  }

  const statements = rules.map((rule) =>
    env.DB.prepare(
      `INSERT INTO detection_rules (id, source, rule_id, kind, match_key, name, path, severity, repo, url, synced_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
       ON CONFLICT(id) DO UPDATE SET
         rule_id = excluded.rule_id,
         kind = excluded.kind,
         match_key = excluded.match_key,
         name = excluded.name,
         severity = excluded.severity,
         url = excluded.url,
         synced_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')`,
    ).bind(
      rule.id,
      rule.source,
      rule.rule_id,
      rule.kind,
      rule.match_key,
      rule.name.slice(0, 300),
      rule.path,
      rule.severity,
      rule.repo,
      rule.url,
    ),
  );

  let written = 0;
  for (const batch of chunk(statements, 50)) {
    await env.DB.batch(batch);
    written += batch.length;
  }

  // PHASE 16C + 17.07 — maintain `has_detection_rule` / `index_tier` for ALL
  // matched AND pruned CVE rows (not truncated at default 200).
  await refreshVulnFlags(env.DB, affectedCves, Math.max(affectedCves.size, 200));

  const catalogSet = new Set(catalogCves);
  const nucleiCount = (nucleiParsed ?? []).length;
  const sigmaCount = (sigmaParsed ?? []).length;
  const catalogMatched = (nucleiParsed ?? []).filter((r) => catalogSet.has(r.match_key.toUpperCase())).length;

  console.log(JSON.stringify({
    type: 'DETECTION_SYNC_COMPLETE',
    subrequests,
    nuclei: nucleiCount,
    sigma: sigmaCount,
    written,
    pruned,
    catalogMatched,
    fetchErrors,
  }));

  return {
    status: 'OK',
    subrequests,
    nuclei: nucleiCount,
    sigma: sigmaCount,
    written,
    pruned,
    catalogMatched,
    ...(fetchErrors.length > 0 ? { fetchErrors } : {}),
  };
}
