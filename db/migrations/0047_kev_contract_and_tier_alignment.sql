-- PHASE 16D.3 — KEV DATE CONTRACT + TIER-1 SUBSTANTIVE-SIGNAL ALIGNMENT.
--
-- 1) `published_at` must always be strict ISO-8601 UTC. The KEV catalog only
--    publishes `dateAdded` as `YYYY-MM-DD`, and the earlier backfill bound that
--    raw string into `published_at`, producing `"2026-11-25"` — a value that
--    broke JSON-LD `datePublished` and the golden-100 date gate.
-- 2) Legacy malformed `published_at` values (`"1.0"` on preview seeds) are
--    repaired from `kev_date_added`, then `modified_at`, else NULL. Never a
--    fabricated date.
-- 3) `index_tier` is re-derived with the tightened substantive-reference rule
--    shared by `packages/intelligence/src/vulnerability/indexTierSql.ts`,
--    `workers/ingest/src/vulnFlags.ts` and `tools/audit-golden-100-cves.mjs`:
--    the generic CISA KEV catalog URL is NOT a second independent reference,
--    `epss_score >= 0.7` IS a genuine signal.
--
-- Strictly additive and idempotent: safe to run on BOTH preview and production.

-- 1. Date-only → strict ISO-8601 UTC.
UPDATE vulnerabilities SET
  published_at = published_at || 'T00:00:00Z'
WHERE published_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]';

-- 2. Malformed legacy values → authoritative ISO date, else NULL.
UPDATE vulnerabilities SET
  published_at = CASE
    WHEN kev_date_added GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'
      THEN kev_date_added || 'T00:00:00Z'
    WHEN modified_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*'
      THEN modified_at
    ELSE NULL
  END
WHERE published_at IS NOT NULL
  AND TRIM(published_at) <> ''
  AND published_at NOT GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*';

-- 3. Re-derive the strict tier across the whole catalog.
UPDATE vulnerabilities SET
  index_tier = CASE
    WHEN provenance_state = 'AUTHORITATIVE_VERIFIED'
      AND TRIM(COALESCE(description, '')) <> ''
      AND TRIM(COALESCE(affected_vendor, '')) <> ''
      AND (
        (CASE WHEN cvss_score IS NOT NULL THEN 1 ELSE 0 END)
        + (CASE WHEN COALESCE(TRIM(cwe_ids_json), '', '[]') NOT IN ('', '[]') THEN 1 ELSE 0 END)
        + (CASE WHEN COALESCE(TRIM(affected_versions_json), '', '[]') NOT IN ('', '[]')
                 OR COALESCE(TRIM(fixed_versions_json), '', '[]') NOT IN ('', '[]') THEN 1 ELSE 0 END)
        + (CASE WHEN COALESCE(TRIM(strategic_brief_json), '') <> '' THEN 1 ELSE 0 END)
        + (CASE WHEN has_poc = 1 THEN 1 ELSE 0 END)
        + (CASE WHEN has_detection_rule = 1 THEN 1 ELSE 0 END)
        + (CASE WHEN has_news_link = 1 THEN 1 ELSE 0 END)
        + (CASE WHEN epss_score IS NOT NULL AND epss_score >= 0.7 THEN 1 ELSE 0 END)
        -- `instr()`, never LIKE/GLOB: D1's SQLite rejects the LIKE form of this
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
    THEN 1
    ELSE 2
  END;
