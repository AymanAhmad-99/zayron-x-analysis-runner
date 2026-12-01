/**
 * PHASE 16C — materialized vulnerability read flags.
 *
 * The public list and curated sitemap order/filter on facts that live in OTHER
 * tables (PoCs, detection rules, actor links, published news). Computing them
 * with correlated `EXISTS` per row is what made a crawler page read millions of
 * D1 rows. The ingest writers call {@link refreshVulnFlags} after landing new
 * evidence so `vulnerabilities.has_poc` / `has_detection_rule` /
 * `has_actor_link` / `has_news_link` / `index_tier` stay TRUE in O(1) reads.
 *
 * Safety: the refresh is keyed by `cve_id`, bounded per call, and never touches
 * any other column. A failure returns false and is the caller's to log; it can
 * never abort an ingest pass.
 */

import { VULN_INDEX_TIER_UPDATE_SQL } from '../../../packages/intelligence/src/vulnerability/indexTierSql';

const CVE_ID_RE = /^CVE-\d{4}-\d{4,19}$/;

export { VULN_INDEX_TIER_UPDATE_SQL };

/** Statement 1 of the two-step batch: materializes cross-table evidence flags. `?1` = cve_id. */
export const VULN_EVIDENCE_FLAGS_SQL = `
UPDATE vulnerabilities SET
  has_poc = CASE
    WHEN EXISTS (SELECT 1 FROM cve_pocs p WHERE p.cve_id = vulnerabilities.cve_id) THEN 1 ELSE 0 END,
  has_detection_rule = CASE
    WHEN EXISTS (
      SELECT 1 FROM detection_rules d
       WHERE d.kind = 'cve' AND d.match_key = vulnerabilities.cve_id
    ) THEN 1 ELSE 0 END,
  has_actor_link = CASE
    WHEN EXISTS (
      SELECT 1 FROM threat_actors a
       WHERE EXISTS (
         SELECT 1 FROM json_each(a.cves_json)
          WHERE UPPER(json_each.value) = UPPER(vulnerabilities.cve_id)
       )
    ) THEN 1 ELSE 0 END,
  has_news_link = CASE
    WHEN EXISTS (
      SELECT 1
        FROM entity_mentions m
        JOIN news_articles n ON n.id = m.news_id AND n.status = 'PUBLISHED'
       WHERE m.entity_type = 'cve'
         AND UPPER(m.entity_slug) = UPPER(vulnerabilities.cve_id)
    ) THEN 1 ELSE 0 END
WHERE cve_id = ?1`;

/**
 * Single-statement recompute of every flag for one row (`?1` = cve_id).
 * Evaluates live `EXISTS(...)` predicates inside `index_tier` so SQLite's
 * pre-update RHS semantics never read stale `has_poc`/`has_detection_rule`/`has_news_link`.
 */
export const VULN_FLAGS_REFRESH_SQL = `
UPDATE vulnerabilities SET
  has_poc = CASE
    WHEN EXISTS (SELECT 1 FROM cve_pocs p WHERE p.cve_id = vulnerabilities.cve_id) THEN 1 ELSE 0 END,
  has_detection_rule = CASE
    WHEN EXISTS (
      SELECT 1 FROM detection_rules d
       WHERE d.kind = 'cve' AND d.match_key = vulnerabilities.cve_id
    ) THEN 1 ELSE 0 END,
  has_actor_link = CASE
    WHEN EXISTS (
      SELECT 1 FROM threat_actors a
       WHERE EXISTS (
         SELECT 1 FROM json_each(a.cves_json)
          WHERE UPPER(json_each.value) = UPPER(vulnerabilities.cve_id)
       )
    ) THEN 1 ELSE 0 END,
  has_news_link = CASE
    WHEN EXISTS (
      SELECT 1
        FROM entity_mentions m
        JOIN news_articles n ON n.id = m.news_id AND n.status = 'PUBLISHED'
       WHERE m.entity_type = 'cve'
         AND UPPER(m.entity_slug) = UPPER(vulnerabilities.cve_id)
    ) THEN 1 ELSE 0 END,
  index_tier = CASE
    -- PHASE 16D — strict Tier 1: verified, describable, vendored, and at least
    -- TWO independent authority signals. A bare KEV stub stays Tier 2.
    -- PHASE 16D.3 — the generic CISA KEV catalog URL is NOT substantive.
    WHEN provenance_state = 'AUTHORITATIVE_VERIFIED'
      AND TRIM(COALESCE(description, '')) <> ''
      AND TRIM(COALESCE(affected_vendor, '')) <> ''
      AND (
        (CASE WHEN cvss_score IS NOT NULL THEN 1 ELSE 0 END)
        + (CASE WHEN COALESCE(TRIM(cwe_ids_json), '', '[]') NOT IN ('', '[]') THEN 1 ELSE 0 END)
        + (CASE WHEN COALESCE(TRIM(affected_versions_json), '', '[]') NOT IN ('', '[]')
                 OR COALESCE(TRIM(fixed_versions_json), '', '[]') NOT IN ('', '[]') THEN 1 ELSE 0 END)
        + (CASE WHEN COALESCE(TRIM(strategic_brief_json), '') <> '' THEN 1 ELSE 0 END)
        + (CASE WHEN EXISTS (SELECT 1 FROM cve_pocs p WHERE p.cve_id = vulnerabilities.cve_id) THEN 1 ELSE 0 END)
        + (CASE WHEN EXISTS (
                   SELECT 1 FROM detection_rules d
                    WHERE d.kind = 'cve' AND d.match_key = vulnerabilities.cve_id
                 ) THEN 1 ELSE 0 END)
        + (CASE WHEN EXISTS (
                   SELECT 1
                     FROM entity_mentions m
                     JOIN news_articles n ON n.id = m.news_id AND n.status = 'PUBLISHED'
                    WHERE m.entity_type = 'cve'
                      AND UPPER(m.entity_slug) = UPPER(vulnerabilities.cve_id)
                 ) THEN 1 ELSE 0 END)
        + (CASE WHEN epss_score IS NOT NULL AND epss_score >= 0.7 THEN 1 ELSE 0 END)
        -- instr(), never LIKE/GLOB: D1's SQLite rejects the LIKE form of this
        -- correlated predicate with "LIKE or GLOB pattern too complex".
        + (CASE WHEN is_exploited_in_wild = 1
                 AND (
                   (substr(LOWER(TRIM(COALESCE(patch_url, ''))), 1, 4) = 'http'
                    AND instr(LOWER(TRIM(patch_url)), 'cisa.gov/known-exploited-vulnerabilities-catalog') = 0)
                   OR EXISTS (
                     SELECT 1
                       FROM json_each(CASE WHEN json_valid(references_json) THEN references_json ELSE '[]' END) AS ref
                      WHERE substr(LOWER(COALESCE(
                              NULLIF(TRIM(json_extract(ref.value, '$.url')), ''),
                              TRIM(CAST(ref.value AS TEXT)),
                              ''
                            )), 1, 4) = 'http'
                        AND instr(LOWER(COALESCE(
                              NULLIF(TRIM(json_extract(ref.value, '$.url')), ''),
                              TRIM(CAST(ref.value AS TEXT)),
                              ''
                            )), 'cisa.gov/known-exploited-vulnerabilities-catalog') = 0
                   )
                 ) THEN 1 ELSE 0 END)
      ) >= 2
    THEN 1 ELSE 2 END
WHERE cve_id = ?1`;

/**
 * Bounded two-statement batch refresh of the rows touched by ONE ingest pass:
 * 1) materialize cross-table evidence flags (`VULN_EVIDENCE_FLAGS_SQL`),
 * 2) compute `index_tier` from the updated flags (`VULN_INDEX_TIER_UPDATE_SQL`).
 */
export async function refreshVulnFlags(
  db: Pick<D1Database, "prepare" | "batch">,
  cveIds: Iterable<unknown>,
  maxRows = 200,
): Promise<number> {
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const raw of cveIds) {
    const cve = String(raw ?? "").trim().toUpperCase();
    if (!CVE_ID_RE.test(cve) || seen.has(cve)) continue;
    seen.add(cve);
    unique.push(cve);
    if (unique.length >= Math.max(1, maxRows)) break;
  }
  if (unique.length === 0) return 0;
  try {
    // PHASE 17.07 — chunk into slices of 25 CVEs (50 statements/batch) so callers
    // syncing up to 1,200+ detection rules never overflow D1 batch limits.
    const chunkSize = 25;
    let updated = 0;
    for (let i = 0; i < unique.length; i += chunkSize) {
      const slice = unique.slice(i, i + chunkSize);
      await db.batch(
        slice.flatMap((cve) => [
          db.prepare(VULN_EVIDENCE_FLAGS_SQL).bind(cve),
          db.prepare(VULN_INDEX_TIER_UPDATE_SQL).bind(cve),
        ]),
      );
      updated += slice.length;
    }
    return updated;
  } catch {
    return 0;
  }
}
