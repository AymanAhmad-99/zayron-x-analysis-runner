/**
 * PHASE 16D.3 — KEV date contract, substantive Tier-1 reference rule, CWE
 * contract and crawl-budget cleanup.
 *
 * Everything here is local: an in-memory SQLite database that runs the REAL
 * writer and tier SQL, the real pure builders, and the real middleware. No
 * network, no wrangler, no remote D1.
 */

import { describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { readFileSync } from "node:fs";
import { KEV_UPSERT_SQL, kevPublishedAtIso } from "../../workers/ingest/src/cisaKevBackfill";
import { VULN_INDEX_TIER_UPDATE_SQL } from "../../packages/intelligence/src/vulnerability/indexTierSql";
import { VULN_FLAGS_REFRESH_SQL } from "../../workers/ingest/src/vulnFlags";
import { normalizeCweIds } from "../../packages/intelligence/src/vulnerability/classification";
import { applyVulnerabilityDto } from "../../packages/intelligence/src/vulnerability/dto";
import { buildAuthoritativeAdvisory } from "../../packages/intelligence/src/vulnerability/reportIntegrity";
import { evaluateRecord, GENERIC_KEV_CATALOG_URL, hasSubstantiveReference } from "../../tools/audit-golden-100-cves.mjs";
import {
  isLegacyGonePath,
  LEGACY_GONE_HEADERS,
  LEGACY_GONE_STATUS,
  legacyRedirectPath,
} from "../../apps/web/app/lib/legacyRoutes";
import { buildNewsSitemap } from "../../apps/web/app/lib/sitemap";
import {
  applyVulnerabilityHtmlCachePolicy,
  PRIVATE_HTML_CACHE_CONTROL,
  PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL,
} from "../../apps/web/app/lib/ssrCachePolicy";

const KEV_TABLE = `
CREATE TABLE vulnerabilities (
  id TEXT PRIMARY KEY,
  cve_id TEXT UNIQUE,
  title TEXT,
  description TEXT,
  severity TEXT,
  is_exploited_in_wild INTEGER DEFAULT 0,
  affected_vendor TEXT,
  affected_product TEXT,
  published_at TEXT,
  kev_due_date TEXT,
  kev_date_added TEXT,
  known_ransomware_campaign_use TEXT,
  references_json TEXT,
  provenance_state TEXT,
  provenance_source TEXT,
  provenance_updated_at TEXT,
  created_at TEXT,
  updated_at TEXT
)`;

function db(): Database {
  const database = new Database(":memory:");
  database.exec(KEV_TABLE);
  return database;
}

function bindKev(
  database: Database,
  overrides: { id?: string; cve?: string; dateAdded?: string | null; dueDate?: string | null; ransomware?: string | null } = {},
) {
  const entry = {
    id: overrides.id ?? "row-1",
    cve: overrides.cve ?? "CVE-2026-1111",
    title: "Example KEV entry",
    description: "A real catalog description.",
    vendor: "Acme",
    product: "Widget",
    dateAdded: overrides.dateAdded === undefined ? "2026-11-25" : overrides.dateAdded,
    dueDate: overrides.dueDate === undefined ? "2026-12-16" : overrides.dueDate,
    ransomware: overrides.ransomware === undefined ? "Known" : overrides.ransomware,
  };
  return database
    .prepare(KEV_UPSERT_SQL)
    .run(
      entry.id,
      entry.cve,
      entry.title,
      entry.description,
      entry.vendor,
      entry.product,
      kevPublishedAtIso(entry.dateAdded),
      entry.dueDate,
      entry.dateAdded,
      entry.ransomware,
      JSON.stringify([
        { url: GENERIC_KEV_CATALOG_URL, source: "cisa-kev", tags: ["kev", "required-action"] },
      ]),
    );
}

function publishedAt(database: Database, cve = "CVE-2026-1111"): string | null {
  const row = database.prepare("SELECT published_at FROM vulnerabilities WHERE cve_id = ?").get(cve) as
    | { published_at: string | null }
    | null;
  return row?.published_at ?? null;
}

describe("Blocker A — KEV published_at is always strict ISO-8601 UTC", () => {
  test("dateAdded is normalized to YYYY-MM-DDT00:00:00Z", () => {
    expect(kevPublishedAtIso("2026-11-25")).toBe("2026-11-25T00:00:00Z");
    expect(kevPublishedAtIso(null)).toBeNull();
    expect(kevPublishedAtIso("1.0")).toBeNull();

    const database = db();
    bindKev(database);
    expect(publishedAt(database)).toBe("2026-11-25T00:00:00Z");
  });

  test("an existing ISO published_at is never clobbered by the catalog date", () => {
    const database = db();
    database
      .prepare(
        `INSERT INTO vulnerabilities (id, cve_id, title, description, severity, is_exploited_in_wild,
           affected_vendor, affected_product, published_at, kev_date_added, kev_due_date, references_json, provenance_state)
         VALUES ('row-1', 'CVE-2026-1111', 'NVD advisory', 'NVD description', 'CRITICAL', 1,
           'Acme', 'Widget', '2026-10-01T12:00:00Z', '2026-11-25', '2026-12-16', '[]', 'AUTHORITATIVE_VERIFIED')`,
      )
      .run();
    // A different due date forces the conflict-update branch to execute.
    bindKev(database, { dueDate: "2026-12-30" });
    expect(publishedAt(database)).toBe("2026-10-01T12:00:00Z");
  });

  test("a legacy date-only published_at is repaired to ISO", () => {
    const database = db();
    database
      .prepare(
        `INSERT INTO vulnerabilities (id, cve_id, title, description, severity, is_exploited_in_wild,
           affected_vendor, affected_product, published_at, kev_date_added, kev_due_date, references_json, provenance_state)
         VALUES ('row-1', 'CVE-2026-1111', 'KEV stub', 'KEV description', 'PENDING_CVSS', 1,
           'Acme', 'Widget', '2026-11-25', '2026-11-25', '2026-12-16', '[]', 'AUTHORITATIVE_VERIFIED')`,
      )
      .run();
    bindKev(database);
    expect(publishedAt(database)).toBe("2026-11-25T00:00:00Z");
  });
});

describe("Blocker B — the generic KEV catalog URL is not a second signal", () => {
  const TIER_TABLE = `
  CREATE TABLE vulnerabilities (
    cve_id TEXT PRIMARY KEY,
    provenance_state TEXT,
    description TEXT,
    affected_vendor TEXT,
    cvss_score REAL,
    cwe_ids_json TEXT,
    affected_versions_json TEXT,
    fixed_versions_json TEXT,
    strategic_brief_json TEXT,
    has_poc INTEGER DEFAULT 0,
    has_detection_rule INTEGER DEFAULT 0,
    has_news_link INTEGER DEFAULT 0,
    epss_score REAL,
    is_exploited_in_wild INTEGER DEFAULT 0,
    patch_url TEXT,
    references_json TEXT,
    index_tier INTEGER DEFAULT 2
  )`;

  function tierWith(references: string, patchUrl: string | null = null): number {
    const database = new Database(":memory:");
    database.exec(TIER_TABLE);
    database
      .prepare(
        `INSERT INTO vulnerabilities (cve_id, provenance_state, description, affected_vendor, cvss_score,
           is_exploited_in_wild, patch_url, references_json)
         VALUES ('CVE-2026-2222', 'AUTHORITATIVE_VERIFIED', 'A description', 'Acme', 9.8, 1, ?, ?)`,
      )
      .run(patchUrl, references);
    database.prepare(VULN_INDEX_TIER_UPDATE_SQL).run("CVE-2026-2222");
    const row = database.prepare("SELECT index_tier FROM vulnerabilities WHERE cve_id = 'CVE-2026-2222'").get() as {
      index_tier: number;
    };
    return row.index_tier;
  }

  test("a 1-signal KEV stub with only the generic catalog URL stays Tier 2", () => {
    const generic = JSON.stringify([{ url: GENERIC_KEV_CATALOG_URL, source: "cisa-kev", tags: ["kev"] }]);
    expect(tierWith(generic)).toBe(2);
    expect(hasSubstantiveReference({ references: [{ url: GENERIC_KEV_CATALOG_URL }] })).toBe(false);
  });

  test("a substantive advisory/vendor/NVD reference is the second signal", () => {
    const nvd = JSON.stringify([{ url: "https://nvd.nist.gov/vuln/detail/CVE-2026-2222", source: "NVD" }]);
    expect(tierWith(nvd)).toBe(1);
    expect(hasSubstantiveReference({ references: [{ url: "https://nvd.nist.gov/vuln/detail/CVE-2026-2222" }] })).toBe(true);
  });

  test("a real non-catalog patch_url also counts", () => {
    expect(tierWith("[]", "https://vendor.example.com/advisory/1")).toBe(1);
  });

  test("the tier SQL never uses the LIKE form D1's SQLite rejects", () => {
    // D1 raises "LIKE or GLOB pattern too complex" for the correlated LIKE form
    // of this predicate; `instr()` is the portable spelling.
    expect(VULN_INDEX_TIER_UPDATE_SQL).not.toContain("LIKE 'http%'");
    expect(VULN_FLAGS_REFRESH_SQL).not.toContain("LIKE 'http%'");
    const migration = readFileSync("db/migrations/0047_kev_contract_and_tier_alignment.sql", "utf8");
    expect(migration).not.toContain("LIKE 'http%'");
    expect(VULN_INDEX_TIER_UPDATE_SQL).toContain("instr(");
  });

  test("the benchmark applies the same rule as the database", () => {
    const base = {
      provenance_state: "AUTHORITATIVE_VERIFIED",
      description: "A description",
      affected_vendor: "Acme",
      cvss_score: 9.8,
      cwe_ids: [],
      affected_versions: [],
      fixed_versions: [],
      strategic_brief: false,
      has_poc: 0,
      has_detection_rule: 0,
      has_news_link: 0,
      is_exploited_in_wild: 1,
      patch_url: null,
      references: [{ url: GENERIC_KEV_CATALOG_URL }],
      index_tier: 2,
      canonical_url: "https://zayron-x.co/intelligence/vulnerabilities/CVE-2026-2222",
      robots: "noindex, follow",
      published_at: "2026-11-25T00:00:00Z",
      modified_at: "2026-11-25T00:00:00Z",
      sitemap_eligible: false,
      sitemap_lastmod: "2026-11-25T00:00:00Z",
      jsonld: { datePublished: "2026-11-25T00:00:00Z", dateModified: "2026-11-25T00:00:00Z" },
      contributing_sources: ["cisa-kev"],
      severity: "CRITICAL",
      operational_priority: "P0",
      cve_id: "CVE-2026-2222",
    };
    const stub = evaluateRecord(base);
    expect(stub.failures).not.toContain("TIER_WRONG:2!=1");
    expect(stub.gates.seo).toBe(true);

    const promoted = evaluateRecord({
      ...base,
      references: [{ url: "https://nvd.nist.gov/vuln/detail/CVE-2026-2222" }],
      index_tier: 1,
      robots: "index, follow",
      sitemap_eligible: true,
    });
    expect(promoted.failures).not.toContain("TIER_WRONG:1!=2");
    expect(promoted.failures).not.toContain("TIER1_TOO_FEW_SIGNALS");
  });
});

describe("Blocker C — canonical cwe_ids string contract", () => {
  test("normalizeCweIds accepts objects and strings, dedupes and filters", () => {
    expect(normalizeCweIds([{ id: "CWE-287", source: "CNA" }, "CWE-79", "cwe-287", { id: "NVD-CWE-noinfo" }])).toEqual([
      "CWE-287",
      "CWE-79",
    ]);
    expect(normalizeCweIds('[{"id":"CWE-89","source":"NVD"}]')).toEqual(["CWE-89"]);
    expect(normalizeCweIds("[]")).toEqual([]);
  });

  test("the public DTO emits canonical strings from an object-shaped row", () => {
    const dto = applyVulnerabilityDto({
      cve_id: "CVE-2026-3333",
      title: "Example",
      description: "Description",
      cwe_ids_json: JSON.stringify([{ id: "CWE-287", source: "CNA" }]),
      index_tier: 2,
    });
    expect(dto.cwe_ids).toEqual(["CWE-287"]);
    expect(dto.cwe_ids_json).toBe('["CWE-287"]');
    expect(dto.cwe_ids.some((id) => !/^CWE-\d+$/.test(id))).toBe(false);
  });

  test("zero CWE_MALFORMED failures for an object-shaped stored row", () => {
    const record = {
      cve_id: "CVE-2026-3333",
      description: "Description",
      affected_vendor: "Acme",
      provenance_state: "AUTHORITATIVE_VERIFIED",
      cvss_score: 7.5,
      severity: "HIGH",
      operational_priority: "P3",
      cwe_ids: normalizeCweIds([{ id: "CWE-287", source: "CNA" }]),
      references: [],
      index_tier: 2,
      robots: "noindex, follow",
      canonical_url: "https://zayron-x.co/intelligence/vulnerabilities/CVE-2026-3333",
      published_at: "2026-11-25T00:00:00Z",
      modified_at: "2026-11-25T00:00:00Z",
      sitemap_eligible: false,
      sitemap_lastmod: "2026-11-25T00:00:00Z",
      jsonld: { datePublished: "2026-11-25T00:00:00Z", dateModified: "2026-11-25T00:00:00Z" },
      contributing_sources: ["nvd"],
    };
    expect(evaluateRecord(record).failures).not.toContain("CWE_MALFORMED");
  });
});

describe("JSON-LD dateModified on a dossier-less CVE", () => {
  test("the advisory exposes the row's real modified_at, never the ingest touch", () => {
    const advisory = buildAuthoritativeAdvisory({
      cve_id: "CVE-2026-4444",
      severity: "CRITICAL",
      cvss_score: 9.8,
      is_exploited_in_wild: 1,
      published_at: "2026-11-27T00:00:00Z",
      modified_at: "2026-11-28T04:55:26.492Z",
      updated_at: "2026-11-29T23:23:30Z",
      provenance_state: "AUTHORITATIVE_VERIFIED",
    });
    expect(advisory?.source_modified_at).toBe("2026-11-28T04:55:26.492Z");
    expect(advisory?.modified_at).toBe("2026-11-28T04:55:26.492Z");
  });

  test("a row without a real modified date leaves source_modified_at null", () => {
    const advisory = buildAuthoritativeAdvisory({
      cve_id: "CVE-2026-5555",
      severity: "CRITICAL",
      cvss_score: 9.8,
      is_exploited_in_wild: 1,
      published_at: "2026-11-27T00:00:00Z",
      updated_at: "2026-11-29T23:23:30Z",
      provenance_state: "AUTHORITATIVE_VERIFIED",
    });
    expect(advisory?.source_modified_at).toBeNull();
    // The display fallback keeps the ingest touch; JSON-LD must not use it.
    expect(advisory?.modified_at).toBe("2026-11-29T23:23:30Z");
  });
});

describe("Crawl-budget cleanup", () => {
  test("/threats/* answers HTTP 410 Gone with noindex", () => {
    expect(isLegacyGonePath("/threats/evt_639a3673-f1d5-43")).toBe(true);
    expect(isLegacyGonePath("/threats")).toBe(true);
    expect(isLegacyGonePath("/threats/evt_639a3673-f1d5-43/")).toBe(true);
    expect(isLegacyGonePath("/intelligence/vulnerabilities")).toBe(false);
    expect(LEGACY_GONE_STATUS).toBe(410);
    expect(LEGACY_GONE_HEADERS["X-Robots-Tag"]).toBe("noindex, nofollow");
    expect(LEGACY_GONE_HEADERS["Cache-Control"]).toBe("public, max-age=86400");
  });

  test("/acceptable-use is a permanent 301 to the canonical legal route", () => {
    expect(legacyRedirectPath("/acceptable-use")).toBe("/legal");
    expect(legacyRedirectPath("/acceptable-use/")).toBe("/legal");
    expect(legacyRedirectPath("/intelligence/vulnerabilities")).toBeNull();
  });

  test("news.xml emits a real ISO <lastmod> on every <url>", () => {
    const xml = buildNewsSitemap(
      [
        { loc: "https://zayron-x.co/news/one", title: "One", publishedAt: "2026-11-29T04:00:00Z" },
        { loc: "https://zayron-x.co/news/two", title: "Two", publishedAt: "2026-11-28T22:15:00Z" },
      ],
      "https://zayron-x.co",
    );
    expect((xml.match(/<url>/g) ?? []).length).toBe(2);
    expect((xml.match(/<lastmod>2026-11-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z<\/lastmod>/g) ?? []).length).toBe(2);
  });

  test("a non-preview 200 HTML catalog/detail response is publicly cacheable", () => {
    const request = new Request("https://zayron-x.co/intelligence/vulnerabilities");
    const ok = applyVulnerabilityHtmlCachePolicy(
      request,
      new Response("<html></html>", { status: 200, headers: { "content-type": "text/html; charset=utf-8" } }),
    );
    expect(ok.headers.get("cache-control")).toBe(PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL);

    const detail = applyVulnerabilityHtmlCachePolicy(
      new Request("https://zayron-x.co/intelligence/vulnerabilities/CVE-2026-1111"),
      new Response("<html></html>", { status: 200, headers: { "content-type": "text/html; charset=utf-8" } }),
    );
    expect(detail.headers.get("cache-control")).toBe(PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL);

    const unavailable = applyVulnerabilityHtmlCachePolicy(
      request,
      new Response("unavailable", { status: 503, headers: { "content-type": "text/html; charset=utf-8" } }),
    );
    expect(unavailable.headers.get("cache-control")).toBe(PRIVATE_HTML_CACHE_CONTROL);
  });
});
