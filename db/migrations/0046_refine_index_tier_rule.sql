-- PHASE 16D — STRICT SEO/GEO TIERING.
--
-- PHASE 16C's convenience rule made every KEV row Tier 1 the moment CISA listed
-- it, even when the row was still an unscored stub with no description, no
-- vendor and no enrichment. Those stubs then entered the curated sitemap and
-- dragged crawl budget onto pages that answer nothing.
--
-- Tier 1 now requires:
--   * provenance_state = 'AUTHORITATIVE_VERIFIED'
--   * a non-empty description AND a non-empty affected_vendor
--   * AT LEAST TWO independent authority signals.
--
-- Everything else is an honest Tier-2 stub: HTTP 200, `noindex, follow`, and
-- excluded from the curated sitemap until the Phase 16B enrichment queue lands
-- CVSS/CWE/versions/references.
--
-- Strictly additive: 0045 stays as committed; this migration re-derives the
-- column with the tightened predicate.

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
        + (CASE WHEN is_exploited_in_wild = 1
                 AND COALESCE(TRIM(references_json), '', '[]') NOT IN ('', '[]') THEN 1 ELSE 0 END)
      ) >= 2
    THEN 1
    ELSE 2
  END;
