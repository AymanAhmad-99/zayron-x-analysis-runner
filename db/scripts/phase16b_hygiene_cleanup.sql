-- PHASE 16B — READ-MODEL DATA HYGIENE
--
-- DESTRUCTIVE SCRIPT — DO NOT EXECUTE AUTOMATICALLY.
-- The coding agent never runs this against any database (local, preview or
-- production). It is an operator-reviewed, idempotent repair for four concrete
-- defects found in the authoritative corpus, and every statement is written so
-- a second run is a no-op.
--
-- Run order: 1) backup/snapshot → 2) sections in order → 3) verify counts.
-- Target database: `zayron-x-db` (D1). Run with:
--   wrangler d1 execute zayron-x-db --remote --file db/scripts/phase16b_hygiene_cleanup.sql
--
-- Replace `--dry-run` style verification with the SELECTs at the bottom first.

-- ─────────────────────────────────────────────────────────────────────────────
-- 1. Non-canonical row ids (`vuln_cve-2026-1234` → `vuln_cve_2026_1234`)
--
-- 109 rows were written with hyphens. The canonical read-model id is
-- `vuln_<lowercased cve with every non-alphanumeric replaced by "_">`
-- (`canonicalCveRowId` in packages/intelligence/src/sources/persistence.ts).
-- ─────────────────────────────────────────────────────────────────────────────

-- Verification (expected ~109 rows):
-- SELECT COUNT(*) FROM vulnerabilities WHERE id LIKE 'vuln_cve-%';

UPDATE vulnerabilities
   SET id = 'vuln_' || LOWER(REPLACE(REPLACE(cve_id, '-', '_'), '.', '_'))
 WHERE id LIKE 'vuln_cve-%'
   AND cve_id LIKE 'CVE-%'
   AND id <> 'vuln_' || LOWER(REPLACE(REPLACE(cve_id, '-', '_'), '.', '_'));

-- ─────────────────────────────────────────────────────────────────────────────
-- 2. Space-separated timestamps → canonical `YYYY-MM-DDTHH:MM:SSZ`
--
-- 1,962 values were stored as `YYYY-MM-DD HH:MM:SS` (or with a fractional
-- part) instead of the ISO-8601 UTC form every reader compares with `<`/`>=`.
-- The `GLOB` guards keep already-valid ISO values untouched.
-- ─────────────────────────────────────────────────────────────────────────────

-- Verification (expected ~1,962 rows across the four columns below):
-- SELECT
--   SUM(published_at GLOB '????-??-?? ??:??:??*') AS bad_published,
--   SUM(modified_at  GLOB '????-??-?? ??:??:??*') AS bad_modified,
--   SUM(created_at   GLOB '????-??-?? ??:??:??*') AS bad_created,
--   SUM(updated_at   GLOB '????-??-?? ??:??:??*') AS bad_updated
-- FROM vulnerabilities;

UPDATE vulnerabilities
   SET published_at = REPLACE(REPLACE(published_at, ' ', 'T'), 'Z', '') || 'Z'
 WHERE published_at GLOB '????-??-?? ??:??:??*'
   AND published_at NOT LIKE '%T%';

UPDATE vulnerabilities
   SET modified_at = REPLACE(REPLACE(modified_at, ' ', 'T'), 'Z', '') || 'Z'
 WHERE modified_at GLOB '????-??-?? ??:??:??*'
   AND modified_at NOT LIKE '%T%';

UPDATE vulnerabilities
   SET created_at = REPLACE(REPLACE(created_at, ' ', 'T'), 'Z', '') || 'Z'
 WHERE created_at GLOB '????-??-?? ??:??:??*'
   AND created_at NOT LIKE '%T%';

UPDATE vulnerabilities
   SET updated_at = REPLACE(REPLACE(updated_at, ' ', 'T'), 'Z', '') || 'Z'
 WHERE updated_at GLOB '????-??-?? ??:??:??*'
   AND updated_at NOT LIKE '%T%';

-- Same defect on the newsroom / malware surfaces (joins the list/detail feeds).
UPDATE news_articles
   SET published_at = REPLACE(REPLACE(published_at, ' ', 'T'), 'Z', '') || 'Z'
 WHERE published_at GLOB '????-??-?? ??:??:??*'
   AND published_at NOT LIKE '%T%';

UPDATE malware_reports
   SET published_at = REPLACE(REPLACE(published_at, ' ', 'T'), 'Z', '') || 'Z'
 WHERE published_at GLOB '????-??-?? ??:??:??*'
   AND published_at NOT LIKE '%T%';

-- ─────────────────────────────────────────────────────────────────────────────
-- 3. Strip spurious `salsa.debian.org/debbugs-team/debbugs` references
--
-- Five rows carry OSV's Debian tracker boilerplate as if it were an advisory
-- reference. Remove only entries whose `url` points at that tracker; leave every
-- other reference (vendors, NVD, CVE.org, exploit indexes) intact.
-- ─────────────────────────────────────────────────────────────────────────────

-- Verification (expected 5 rows):
-- SELECT COUNT(*) FROM vulnerabilities
--  WHERE references_json LIKE '%salsa.debian.org/debbugs-team/debbugs%';

UPDATE vulnerabilities
   SET references_json = (
     SELECT json_group_array(json(value))
       FROM json_each(vulnerabilities.references_json)
      WHERE json_extract(value, '$.url') NOT LIKE '%salsa.debian.org/debbugs-team/debbugs%'
   )
 WHERE references_json IS NOT NULL
   AND references_json LIKE '%salsa.debian.org/debbugs-team/debbugs%'
   AND json_valid(references_json)
   AND json_type(references_json) = 'array';

-- ─────────────────────────────────────────────────────────────────────────────
-- 4. `UNKNOWN` severity → `PENDING_CVSS`
--
-- `UNKNOWN` is not a severity. An unscored row is honestly `PENDING_CVSS`
-- (rendered "Pending CVSS"); `UNCLASSIFIED` is likewise a sentinel, not a band.
-- ─────────────────────────────────────────────────────────────────────────────

-- Verification (expected > 0 before, 0 after):
-- SELECT severity, COUNT(*) FROM vulnerabilities GROUP BY severity ORDER BY 2 DESC;

UPDATE vulnerabilities
   SET severity = 'PENDING_CVSS'
 WHERE UPPER(COALESCE(severity, '')) IN ('UNKNOWN', 'UNCLASSIFIED', 'PENDING', '');

-- ─────────────────────────────────────────────────────────────────────────────
-- POST-RUN VERIFICATION (all expectations must hold)
-- ─────────────────────────────────────────────────────────────────────────────
-- 1) SELECT COUNT(*) FROM vulnerabilities WHERE id LIKE 'vuln_cve-%';        -- 0
-- 2) SELECT COUNT(*) FROM vulnerabilities
--     WHERE published_at GLOB '????-??-?? ??:??:??*';                        -- 0
-- 3) SELECT COUNT(*) FROM vulnerabilities
--     WHERE references_json LIKE '%salsa.debian.org/debbugs-team/debbugs%';  -- 0
-- 4) SELECT COUNT(*) FROM vulnerabilities
--     WHERE UPPER(COALESCE(severity, '')) IN ('UNKNOWN','UNCLASSIFIED');     -- 0
-- 5) SELECT COUNT(*) FROM vulnerabilities WHERE severity = 'PENDING_CVSS';   -- real backlog
