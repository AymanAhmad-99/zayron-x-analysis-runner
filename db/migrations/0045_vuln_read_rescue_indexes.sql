-- PHASE 16C — D1 READ RESCUE: materialized flags + covering composite indexes.
--
-- WHY
-- The hot list query sorted with two correlated `EXISTS (SELECT 1 FROM cve_pocs …)`
-- / `EXISTS (SELECT 1 FROM detection_rules …)` subqueries and the curated sitemap
-- gate ran three more per row. D1 billed a row read for every correlated probe,
-- so one crawler page could read millions of rows. The flags below materialize
-- those facts ONCE per row, maintained by the ingest writers, and the composite
-- indexes make the ordered page an index range scan instead of a full scan plus
-- a TEMP B-TREE sort.
--
-- IDEMPOTENCY
-- SQLite has no `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` (see 0028/0032), so
-- this migration is single-run: it is recorded in `d1_migrations` and never
-- replayed. Every index statement is guarded with IF NOT EXISTS.

ALTER TABLE vulnerabilities ADD COLUMN has_poc INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vulnerabilities ADD COLUMN has_detection_rule INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vulnerabilities ADD COLUMN has_actor_link INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vulnerabilities ADD COLUMN has_news_link INTEGER NOT NULL DEFAULT 0;
-- 1 = enriched/curated (eligible for the curated sitemap), 2 = stub.
ALTER TABLE vulnerabilities ADD COLUMN index_tier INTEGER NOT NULL DEFAULT 2;

-- Backfill from the authoritative evidence tables. A single UPDATE keeps the
-- whole backfill in one statement so a crawl cannot observe a half-built flag
-- set. `index_tier` mirrors `curatedVulnerabilitySitemapWhere()`: KEV, a PoC, a
-- real detection rule, a linked actor/campaign, published news coverage, or an
-- authoritative CVSS score all make a row curated.
UPDATE vulnerabilities SET
  has_poc = CASE
    WHEN EXISTS (SELECT 1 FROM cve_pocs p WHERE p.cve_id = vulnerabilities.cve_id) THEN 1
    ELSE 0
  END,
  has_detection_rule = CASE
    WHEN EXISTS (
      SELECT 1 FROM detection_rules d
       WHERE d.kind = 'cve' AND d.match_key = vulnerabilities.cve_id
    ) THEN 1
    ELSE 0
  END,
  has_actor_link = CASE
    WHEN EXISTS (
      SELECT 1 FROM threat_actors a
       WHERE EXISTS (
         SELECT 1 FROM json_each(a.cves_json)
          WHERE UPPER(json_each.value) = UPPER(vulnerabilities.cve_id)
       )
    ) THEN 1
    ELSE 0
  END,
  has_news_link = CASE
    WHEN EXISTS (
      SELECT 1
        FROM entity_mentions m
        JOIN news_articles n ON n.id = m.news_id AND n.status = 'PUBLISHED'
       WHERE m.entity_type = 'cve'
         AND UPPER(m.entity_slug) = UPPER(vulnerabilities.cve_id)
    ) THEN 1
    ELSE 0
  END;

UPDATE vulnerabilities SET
  index_tier = CASE
    WHEN is_exploited_in_wild = 1
      OR has_poc = 1
      OR has_detection_rule = 1
      OR has_actor_link = 1
      OR has_news_link = 1
      OR (kev_due_date IS NOT NULL AND TRIM(kev_due_date) <> '')
      OR (cvss_score IS NOT NULL AND provenance_state = 'AUTHORITATIVE_VERIFIED')
    THEN 1
    ELSE 2
  END;

-- `vulnerabilities_cve_id_unique` already serves every equality lookup and is
-- the conflict target for `ON CONFLICT(cve_id)`. The second, plain index on the
-- same column is pure write amplification (every upsert updates two B-trees).
DROP INDEX IF EXISTS idx_vulnerabilities_cve_id;

-- THE hot list: equality on provenance plus the exact triage ORDER BY, so the
-- page is read from one index in order and never sorted in a TEMP B-TREE.
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_triage_order
  ON vulnerabilities (
    provenance_state,
    is_exploited_in_wild DESC,
    has_poc DESC,
    has_detection_rule DESC,
    epss_score DESC,
    cvss_score DESC,
    cve_id ASC
  );

-- Curated sitemap and the Tier-1 scan: the whole eligibility predicate collapses
-- to `provenance_state = ? AND index_tier = 1`, ordered by id.
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_curated_tier
  ON vulnerabilities (provenance_state, index_tier, cve_id ASC);

-- Unscored KEV enrichment selector: KEV rows with no CVSS, least recently
-- checked first, without a full table scan.
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_kev_enrich_queue
  ON vulnerabilities (provenance_state, is_exploited_in_wild, cvss_score, last_checked_at);
