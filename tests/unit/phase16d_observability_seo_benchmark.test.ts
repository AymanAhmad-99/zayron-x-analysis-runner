/**
 * PHASE 16D — observability, strict SEO/GEO tiering, RSS and the 100-CVE
 * golden benchmark. Everything here is local: an in-memory SQLite database that
 * runs the REAL tier SQL, the real pure builders, injected telemetry doubles and
 * the CLI subprocess. No network, no wrangler, no remote D1.
 */

import { describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { VULN_FLAGS_REFRESH_SQL } from "../../workers/ingest/src/vulnFlags";
import { curatedVulnerabilitySitemapWhere, sitemapRowsQuery } from "../../workers/api/src/sitemap";
import {
  recordMetricPoint,
  structuredLog,
  type AnalyticsEngineDatasetLike,
} from "../../packages/intelligence/src/observability/metrics";
import {
  classifyTailItem,
  createAlertDedupe,
  deliverAlert,
  selectAlerts,
  type TailItem,
} from "../../workers/ops-tail/src/index";
import { articleJsonLd, BRAND_SAME_AS } from "../../apps/web/app/lib/jsonLd";
import { BRAND_SAME_AS as SEO_SAME_AS } from "../../apps/web/app/lib/seo";
import {
  buildVulnerabilityRss,
  honestSeverity,
  isFeedEligible,
  RSS_CACHE_CONTROL,
} from "../../apps/web/app/lib/cveRss";
import {
  PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL,
  vulnerabilityHtmlCacheControl,
} from "../../apps/web/app/lib/ssrCachePolicy";

/* ── 1. strict index_tier (the real SQL, not a string assertion) ─────────── */

function tierDb(): Database {
  const db = new Database(":memory:");
  db.exec(`
    CREATE TABLE vulnerabilities (
      id TEXT PRIMARY KEY, cve_id TEXT NOT NULL,
      provenance_state TEXT, description TEXT, affected_vendor TEXT,
      cvss_score REAL, cwe_ids_json TEXT, affected_versions_json TEXT,
      fixed_versions_json TEXT, strategic_brief_json TEXT, references_json TEXT,
      is_exploited_in_wild INTEGER NOT NULL DEFAULT 0,
      has_poc INTEGER NOT NULL DEFAULT 0,
      has_detection_rule INTEGER NOT NULL DEFAULT 0,
      has_actor_link INTEGER NOT NULL DEFAULT 0,
      has_news_link INTEGER NOT NULL DEFAULT 0,
      index_tier INTEGER NOT NULL DEFAULT 2
    );
    CREATE TABLE cve_pocs (cve_id TEXT);
    CREATE TABLE detection_rules (kind TEXT, match_key TEXT);
    CREATE TABLE threat_actors (cves_json TEXT);
    CREATE TABLE entity_mentions (entity_type TEXT, entity_slug TEXT, news_id TEXT);
    CREATE TABLE news_articles (id TEXT, status TEXT);
  `);
  return db;
}

const insert = `INSERT INTO vulnerabilities
  (id, cve_id, provenance_state, description, affected_vendor, cvss_score,
   cwe_ids_json, affected_versions_json, fixed_versions_json, strategic_brief_json,
   references_json, is_exploited_in_wild, index_tier)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`;

describe("PHASE 16D strict index_tier", () => {
  test("unscored KEV stub stays Tier 2 (the 16C shortcut is gone)", () => {
    const db = tierDb();
    // Deliberately seeded as Tier 1, exactly what the old KEV shortcut wrote.
    db.prepare(insert).run("c1", "CVE-2026-1001", "AUTHORITATIVE_VERIFIED", "", "", null, "[]", "[]", "[]", null, "[]", 1, 1);
    db.prepare(VULN_FLAGS_REFRESH_SQL).run("CVE-2026-1001");
    const row = db.prepare("SELECT index_tier FROM vulnerabilities WHERE cve_id = ?").get("CVE-2026-1001") as { index_tier: number };
    expect(row.index_tier).toBe(2);
  });

  test("enriched KEV with CVSS + CWE + refs becomes Tier 1", () => {
    const db = tierDb();
    db.prepare(insert).run(
      "c2", "CVE-2026-1002", "AUTHORITATIVE_VERIFIED", "RCE in the management plane.", "Cisco", 9.8,
      '["CWE-78"]', "[]", "[]", null,
      '[{"url":"https://sec.cloudapps.cisco.com/advisory/x"}]', 1, 2,
    );
    db.prepare(VULN_FLAGS_REFRESH_SQL).run("CVE-2026-1002");
    const row = db.prepare("SELECT index_tier FROM vulnerabilities WHERE cve_id = ?").get("CVE-2026-1002") as { index_tier: number };
    expect(row.index_tier).toBe(1);
  });

  test("a verified row with only ONE signal is Tier 2; two signals is Tier 1", () => {
    const db = tierDb();
    db.prepare(insert).run("c3", "CVE-2026-1003", "AUTHORITATIVE_VERIFIED", "desc", "Apache", 7.5, "[]", "[]", "[]", null, "[]", 0, 1);
    db.prepare(insert).run("c4", "CVE-2026-1004", "AUTHORITATIVE_VERIFIED", "desc", "Apache", 7.5, '["CWE-79"]', "[]", "[]", null, "[]", 0, 2);
    db.prepare(VULN_FLAGS_REFRESH_SQL).run("CVE-2026-1003");
    db.prepare(VULN_FLAGS_REFRESH_SQL).run("CVE-2026-1004");
    const tiers = db.prepare("SELECT cve_id, index_tier FROM vulnerabilities ORDER BY cve_id").all() as Array<{ cve_id: string; index_tier: number }>;
    expect(tiers).toEqual([
      { cve_id: "CVE-2026-1003", index_tier: 2 },
      { cve_id: "CVE-2026-1004", index_tier: 1 },
    ]);
  });

  test("the KEV upsert no longer assigns index_tier; migration 0046 is additive", () => {
    const kevSource = readFileSync("workers/ingest/src/cisaKevBackfill.ts", "utf8");
    const upsert = kevSource.slice(kevSource.indexOf("KEV_UPSERT_SQL"));
    expect(upsert.slice(0, upsert.indexOf("`", 300))).not.toMatch(/index_tier\s*=/);
    const migration = readFileSync("db/migrations/0046_refine_index_tier_rule.sql", "utf8");
    expect(migration).toContain(">= 2");
    expect(migration).toContain("AUTHORITATIVE_VERIFIED");
  });

  test("curated sitemap is strictly Tier 1 and cannot be widened by linked IDs", () => {
    const where = curatedVulnerabilitySitemapWhere(["CVE-2026-9999"]);
    expect(where).toContain("index_tier = 1");
    expect(where).toContain("AUTHORITATIVE_VERIFIED");
    expect(where).not.toContain("has_poc");
    expect(where).not.toContain("CVE-2026-9999");
    const query = sitemapRowsQuery("vulnerabilities", [], 10, 0);
    expect(query.sql).toContain("kev_date_added");
  });
});

/* ── 2. sitemap shard duplication ────────────────────────────────────────── */

describe("PHASE 16D malware shard dedupe", () => {
  test("family hubs and supply-chain dossiers are fetched only on shard 1", () => {
    const source = readFileSync("apps/web/app/sitemaps/[shard]/route.ts", "utf8");
    expect(source).toContain('parsed.kind === "malware" && parsed.page === 1 ? getIocFamilies()');
    expect(source).toContain('parsed.kind === "malware" && parsed.page === 1 ? getSupplyChainDossiers(30)');
    expect(source).toContain('if (parsed.kind === "malware" && parsed.page === 1) {');
  });
});

/* ── 3. JSON-LD / GEO ────────────────────────────────────────────────────── */

describe("PHASE 16D TechArticle JSON-LD", () => {
  const node = articleJsonLd({
    type: "TechArticle",
    url: "https://zayron-x.co/intelligence/vulnerabilities/CVE-2026-1002",
    siteUrl: "https://zayron-x.co",
    identifier: "CVE-2026-1002",
    headline: "CVE-2026-1002 · Cisco IOS XE · CRITICAL",
    description: "RCE in the management plane.",
    datePublished: "2026-01-10T00:00:00Z",
    dateModified: "2026-02-01T10:30:00Z",
    about: { "@type": "SoftwareApplication", name: "Cisco IOS XE" },
    mentions: [{ "@type": "DefinedTerm", termCode: "CWE-78", inDefinedTermSet: "https://cwe.mitre.org/" }],
  }) as Record<string, any>;

  test("real dates, headline, entity grounding", () => {
    expect(node.dateModified).toBe("2026-02-01T10:30:00Z");
    expect(node.datePublished).toBe("2026-01-10T00:00:00Z");
    expect(node.headline).toContain("Cisco IOS XE");
    expect(node.about.name).toBe("Cisco IOS XE");
    expect(node.mentions[0].termCode).toBe("CWE-78");
  });

  test("the detail page never uses the ingest-touch updated_at as dateModified", () => {
    const page = readFileSync("apps/web/app/intelligence/vulnerabilities/[id]/page.tsx", "utf8");
    expect(page).not.toContain("dateModified: report.updated_at");
    expect(page).toContain("dateModified: report.modified_at ?? report.published_at");
    expect(page).toContain("canonicalPath(id.toUpperCase())");
  });

  test("BRAND_SAME_AS is one unified list, including Bluesky", () => {
    expect(SEO_SAME_AS).toEqual(BRAND_SAME_AS);
    expect(BRAND_SAME_AS).toContain("https://bsky.app/profile/zayron-x.co");
    expect(BRAND_SAME_AS.length).toBeGreaterThanOrEqual(4);
  });
});

/* ── 4. RSS feed ─────────────────────────────────────────────────────────── */

describe("PHASE 16D CVE/KEV RSS", () => {
  const base = {
    modified_at: "2026-02-01T10:30:00Z",
    published_at: "2026-01-10T00:00:00Z",
    affected_vendor: "Ivanti",
    affected_product: "Connect Secure",
  };

  test("honest severity and priority framing, never UNKNOWN", () => {
    expect(honestSeverity({ severity: "MEDIUM", kev: true })).toBe("MEDIUM");
    expect(honestSeverity({ severity: "UNKNOWN" })).toBe("Pending CVSS");
    const xml = buildVulnerabilityRss([
      { ...base, id: "CVE-2026-2001", severity: "MEDIUM", kev: true, priority: "P0", summary: "Auth bypass & RCE <script>" },
      { ...base, id: "CVE-2026-2002", severity: "LOW", kev: false, priority: "P3" },
    ]);
    expect(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
    expect(xml).toContain('<rss version="2.0"');
    expect(xml).toContain('rel="self"');
    expect(xml).toContain('rel="hub"');
    expect(xml).toContain("P0 · CISA KEV");
    expect(xml).toContain("<pubDate>Sun, 01 Feb 2026 10:30:00 GMT</pubDate>");
    expect(xml).toContain("Auth bypass &amp; RCE &lt;script&gt;");
    expect(xml).not.toContain("UNKNOWN");
    // MEDIUM + KEV is eligible; LOW without KEV is not.
    expect(isFeedEligible({ ...base, severity: "MEDIUM", kev: true })).toBe(true);
    expect(isFeedEligible({ ...base, severity: "LOW", kev: false, priority: "P3" })).toBe(false);
  });

  test("caps at 30 items and caches for 5 minutes with a 30-minute SWR window", () => {
    const rows = Array.from({ length: 40 }, (_, index) => ({
      ...base,
      id: `CVE-2026-3${String(index).padStart(3, "0")}`,
      severity: "CRITICAL",
      kev: true,
      priority: "P0",
    }));
    const xml = buildVulnerabilityRss(rows);
    expect((xml.match(/<item>/g) || []).length).toBe(30);
    expect(RSS_CACHE_CONTROL).toBe("public, s-maxage=300, stale-while-revalidate=1800");
  });
});

/* ── 5. WAE + tail worker ────────────────────────────────────────────────── */

describe("PHASE 16D observability", () => {
  test("recordMetricPoint is fail-open and shaped for WAE", () => {
    const points: Array<Record<string, any>> = [];
    const dataset: AnalyticsEngineDatasetLike = { writeDataPoint: (point) => points.push(point as Record<string, any>) };
    expect(recordMetricPoint(dataset, { kind: "api_request", route: "/api/v1/x", cache_status: "HIT", status_code: 200, duration_ms: 12 })).toBe(true);
    expect(points[0].blobs).toEqual(["api_request", "/api/v1/x", "HIT", "200"]);
    expect(recordMetricPoint(undefined, { kind: "syndication", platform: "bluesky", status: "posted" })).toBe(false);
    const throwing: AnalyticsEngineDatasetLike = { writeDataPoint: () => { throw new Error("down"); } };
    expect(recordMetricPoint(throwing, { kind: "pipeline", pipeline: "cti", stage: "x", outcome: "OK" })).toBe(false);
    const lines: string[] = [];
    structuredLog((line) => lines.push(line), { traceId: "t1", cveId: "CVE-2026-1", stage: "enrich", status: "ERROR", durationMs: 5 });
    expect(JSON.parse(lines[0]).level).toBe("error");
  });

  test("tail worker filters only failures and deduplicates bursts", () => {
    expect(classifyTailItem({ scriptName: "api", outcome: "ok" })).toBeNull();
    expect(classifyTailItem({ scriptName: "api", outcome: "exception" })?.reason).toBe("OUTCOME");
    expect(classifyTailItem({ scriptName: "api", outcome: "ok", exceptions: [{ name: "TypeError", message: "x" }] })?.reason).toBe("EXCEPTION");
    expect(classifyTailItem({ scriptName: "api", outcome: "ok", logs: [{ level: "error", message: "boom" }] })?.reason).toBe("ERROR_LOG");
    const dedupe = createAlertDedupe(60_000, 10);
    expect(dedupe.shouldEmit("k", 1000)).toBe(true);
    expect(dedupe.shouldEmit("k", 1500)).toBe(false);
    expect(dedupe.shouldEmit("k", 70_000)).toBe(true);
    const events: TailItem[] = Array.from({ length: 10 }, (_, index) => ({ scriptName: `w${index}`, outcome: "exception" }));
    expect(selectAlerts(events, Date.now()).length).toBe(5);
  });

  test("an unconfigured tail worker is a clean no-op", async () => {
    expect(await deliverAlert({}, classifyTailItem({ scriptName: "api", outcome: "exception" })!)).toBe(false);
  });

  test("503 responses are never publicly cached", () => {
    expect(vulnerabilityHtmlCacheControl(503)).toBe("private, no-store");
    expect(vulnerabilityHtmlCacheControl(200)).toBe(PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL);
  });
});

/* ── 6. 100-CVE golden benchmark CLI ─────────────────────────────────────── */

function runCli(args: string[]) {
  return spawnSync(process.execPath, ["tools/audit-golden-100-cves.mjs", ...args], {
    encoding: "utf8",
    timeout: 30_000,
  });
}

describe("PHASE 16D golden benchmark CLI", () => {
  test("--fixture scores 100/100 and exits 0", () => {
    const run = runCli(["--fixture", "--json"]);
    expect(run.status).toBe(0);
    const report = JSON.parse(run.stdout);
    expect(report.total).toBe(100);
    expect(report.score).toBe(100);
    expect(report.min_score).toBe(98);
  });

  test("injected date spoof exits 1", () => {
    const run = runCli(["--fixture", "--min-score", "100", "--inject-defect", "date", "--json"]);
    expect(run.status).toBe(1);
    expect(JSON.parse(run.stdout).score).toBeLessThan(100);
  });

  test("injected severity inflation exits 1", () => {
    const run = runCli(["--fixture", "--min-score", "100", "--inject-defect", "severity", "--json"]);
    expect(run.status).toBe(1);
    expect(JSON.parse(run.stdout).score).toBeLessThan(100);
  });
});
