/**
 * PHASE 16D — observability, strict SEO/GEO tiering, RSS and the 100-CVE
 * golden benchmark. Everything here is local: an in-memory SQLite database that
 * runs the REAL tier SQL, the real pure builders, injected telemetry doubles and
 * the CLI subprocess. No network, no wrangler, no remote D1.
 */

import { describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  refreshVulnFlags,
  VULN_EVIDENCE_FLAGS_SQL,
  VULN_FLAGS_REFRESH_SQL,
  VULN_INDEX_TIER_UPDATE_SQL,
} from "../../workers/ingest/src/vulnFlags";
import {
  loadSyndicationCandidates,
  SELECT_SYNDICATION_HIGH_EPSS_SQL,
  SELECT_SYNDICATION_KEV_SQL,
} from "../../workers/syndicate/src/signalGate";
import { buildPipelineHealthPayload } from "../../workers/api/src/pipelineHealth";
import { checkEnvIsolation } from "../../tools/check-env-isolation.mjs";
import { loadLive, scoreRecords } from "../../tools/audit-golden-100-cves.mjs";
import { curatedVulnerabilitySitemapWhere, sitemapRowsQuery } from "../../workers/api/src/sitemap";
import {
  normalizeMetricRoute,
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
  applyVulnerabilityHtmlCachePolicy,
  PRIVATE_HTML_CACHE_CONTROL,
  PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL,
  vulnerabilityHtmlCacheControl,
} from "../../apps/web/app/lib/ssrCachePolicy";
import { buildVulnerabilityDto } from "../../packages/intelligence/src/vulnerability/dto";
import { projectVulnerabilityReportPublicRead } from "../../packages/intelligence/src/vulnerability/reportIntegrity";
import { GET as sitemapShardGET } from "../../apps/web/app/sitemaps/[shard]/route";

/* ── 1. strict index_tier (the real SQL, not a string assertion) ─────────── */

function tierDb(): Database {
  const db = new Database(":memory:");
  db.exec(`
    CREATE TABLE vulnerabilities (
      id TEXT PRIMARY KEY, cve_id TEXT NOT NULL,
      provenance_state TEXT, description TEXT, affected_vendor TEXT,
      cvss_score REAL, epss_score REAL, patch_url TEXT,
      cwe_ids_json TEXT, affected_versions_json TEXT,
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
    expect(page).not.toContain("advisory?.modified_at");
    // PHASE 0.1 — the JSON-LD date chain lives in the resolver now, so the page
    // passes only REAL dates: report modified, advisory last-modified, publish.
    expect(page).toContain("reportModifiedAt: report.modified_at");
    expect(page).toContain("advisorySourceModifiedAt: advisory?.source_modified_at");
    expect(page).toContain("reportPublishedAt: report.published_at");
    expect(page).toContain("dateModified: jsonLdDates.dateModified");
    expect(page).toContain("canonicalPath(id.toUpperCase())");

    // PHASE 16D.3 order is preserved inside the resolver, and the ingest touch
    // (`updated_at`) is never an input.
    const resolver = readFileSync("apps/web/app/lib/isoTimestamp.ts", "utf8");
    expect(resolver).not.toContain("updated_at");
    const reportModified = resolver.indexOf("toIsoUtc(input.reportModifiedAt)");
    const advisoryModified = resolver.indexOf("toIsoUtc(input.advisorySourceModifiedAt)");
    const publishedFallback = resolver.indexOf("reportPublished,", advisoryModified);
    expect(reportModified).toBeGreaterThan(-1);
    expect(advisoryModified).toBeGreaterThan(reportModified);
    expect(publishedFallback).toBeGreaterThan(advisoryModified);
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

  test("injected date spoof exits 1 even under default --min-score 98", () => {
    const run = runCli(["--fixture", "--inject-defect", "date", "--json"]);
    expect(run.status).toBe(1);
    const report = JSON.parse(run.stdout);
    expect(report.hard_failed).toBe(1);
    expect(report.ok).toBe(false);
    expect(report.score).toBeLessThan(100);
  });

  test("injected severity inflation exits 1 even under default --min-score 98", () => {
    const run = runCli(["--fixture", "--inject-defect", "severity", "--json"]);
    expect(run.status).toBe(1);
    const report = JSON.parse(run.stdout);
    expect(report.hard_failed).toBe(1);
    expect(report.ok).toBe(false);
    expect(report.score).toBeLessThan(100);
  });
});

/* ── 7. Phase 16D.1 remediation regression suite ─────────────────────────── */

function sqliteAsD1(db: Database, failingSqlSubstrings: string[] = []) {
  const makeStmt = (sql: string, params: unknown[] = []) => {
    const shouldFail = () => failingSqlSubstrings.some((needle) => sql.includes(needle));
    return {
      bind(...nextParams: unknown[]) {
        return makeStmt(sql, nextParams);
      },
      async first<T = unknown>() {
        if (shouldFail()) throw new Error(`Injected D1 failure for ${sql.slice(0, 40)}`);
        return (db.prepare(sql).get(...params) as T | undefined) ?? null;
      },
      async all<T = unknown>() {
        if (shouldFail()) throw new Error(`Injected D1 failure for ${sql.slice(0, 40)}`);
        return { results: db.prepare(sql).all(...params) as T[] };
      },
      async run() {
        if (shouldFail()) throw new Error(`Injected D1 failure for ${sql.slice(0, 40)}`);
        db.prepare(sql).run(...params);
        return { success: true, meta: {} };
      },
      __sql: sql,
      __params: params,
    };
  };
  return {
    prepare: (sql: string) => makeStmt(sql),
    async batch(stmts: Array<{ run(): Promise<unknown> }>) {
      const out = [];
      for (const stmt of stmts) {
        out.push(await stmt.run());
      }
      return out;
    },
  };
}

describe("PHASE 16D.1 remediation contracts", () => {
  test("refreshVulnFlags two-statement batch promotes Tier 2 -> Tier 1 on FIRST pass when a PoC lands", async () => {
    const db = tierDb();
    db.prepare(insert).run(
      "c5",
      "CVE-2026-1005",
      "AUTHORITATIVE_VERIFIED",
      "Remote code execution.",
      "Cisco",
      9.1,
      "[]",
      "[]",
      "[]",
      null,
      "[]",
      0,
      2,
    );
    db.prepare("INSERT INTO cve_pocs (cve_id) VALUES (?)").run("CVE-2026-1005");

    expect(VULN_EVIDENCE_FLAGS_SQL).toContain("has_poc");
    expect(VULN_INDEX_TIER_UPDATE_SQL).toContain("index_tier");
    const count = await refreshVulnFlags(sqliteAsD1(db) as unknown as D1Database, ["CVE-2026-1005"]);
    expect(count).toBe(1);

    const row = db
      .prepare("SELECT has_poc, index_tier FROM vulnerabilities WHERE cve_id = ?")
      .get("CVE-2026-1005") as { has_poc: number; index_tier: number };
    expect(row).toEqual({ has_poc: 1, index_tier: 1 });
  });

  test("pocSync decouples refreshVulnFlags from INDEXNOW_KEY and strategicRunner triggers tier update", () => {
    const db = tierDb();
    db.prepare(insert).run(
      "c6",
      "CVE-2026-1006",
      "AUTHORITATIVE_VERIFIED",
      "Privilege escalation.",
      "Microsoft",
      8.1,
      "[]",
      "[]",
      "[]",
      JSON.stringify({ executive_verdict: "Critical patch needed" }),
      "[]",
      0,
      2,
    );
    db.prepare(VULN_INDEX_TIER_UPDATE_SQL).run("CVE-2026-1006");
    const row = db
      .prepare("SELECT index_tier FROM vulnerabilities WHERE cve_id = ?")
      .get("CVE-2026-1006") as { index_tier: number };
    expect(row.index_tier).toBe(1);

    const pocSync = readFileSync("workers/ingest/src/pocSync.ts", "utf8");
    const refreshPos = pocSync.indexOf("await refreshVulnFlags(env.DB, summary.cvss)");
    const keyPos = pocSync.indexOf("if (env?.INDEXNOW_KEY)");
    expect(refreshPos).toBeGreaterThan(-1);
    expect(keyPos).toBeGreaterThan(refreshPos);

    const runner = readFileSync("packages/intelligence/src/vulnerability/strategicRunner.ts", "utf8");
    expect(runner).toContain("VULN_INDEX_TIER_UPDATE_SQL");
  });

  test("runtime Cache-Control wrapper protects 503s and rss.xml while caching 200 GET HTML", () => {
    const html200 = new Response("<html>ok</html>", {
      status: 200,
      headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store, must-revalidate" },
    });
    const detailGet = applyVulnerabilityHtmlCachePolicy(
      new Request("https://zayron-x.co/intelligence/vulnerabilities/CVE-2026-1002"),
      html200,
    );
    expect(detailGet.headers.get("Cache-Control")).toBe(PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL);

    const err503 = applyVulnerabilityHtmlCachePolicy(
      new Request("https://zayron-x.co/intelligence/vulnerabilities/CVE-2026-1002"),
      new Response("Service Unavailable", { status: 503, headers: { "Content-Type": "text/html" } }),
    );
    expect(err503.headers.get("Cache-Control")).toBe(PRIVATE_HTML_CACHE_CONTROL);

    const rssOk = applyVulnerabilityHtmlCachePolicy(
      new Request("https://zayron-x.co/intelligence/vulnerabilities/rss.xml"),
      new Response("<rss/>", {
        status: 200,
        headers: { "Content-Type": "application/rss+xml; charset=utf-8", "Cache-Control": RSS_CACHE_CONTROL },
      }),
    );
    expect(rssOk.headers.get("Cache-Control")).toBe(RSS_CACHE_CONTROL);

    const rss503 = applyVulnerabilityHtmlCachePolicy(
      new Request("https://zayron-x.co/intelligence/vulnerabilities/rss.xml"),
      new Response("unavailable", {
        status: 503,
        headers: { "Content-Type": "text/plain", "Cache-Control": "no-store" },
      }),
    );
    expect(rss503.headers.get("Cache-Control")).toBe("no-store");

    const filtered = applyVulnerabilityHtmlCachePolicy(
      new Request("https://zayron-x.co/intelligence/vulnerabilities?q=cisco"),
      new Response("<html/>", { status: 200, headers: { "Content-Type": "text/html" } }),
    );
    expect(filtered.headers.get("Cache-Control")).toBe(PRIVATE_HTML_CACHE_CONTROL);

    const authed = applyVulnerabilityHtmlCachePolicy(
      new Request("https://zayron-x.co/intelligence/vulnerabilities/CVE-2026-1002", {
        headers: { cookie: "session=abc" },
      }),
      new Response("<html/>", { status: 200, headers: { "Content-Type": "text/html" } }),
    );
    expect(authed.headers.get("Cache-Control")).toBe(PRIVATE_HTML_CACHE_CONTROL);
  });

  test("social syndication queries and loader strictly block Tier-2 CVE stubs", async () => {
    expect(SELECT_SYNDICATION_KEV_SQL).toContain("AND index_tier = 1");
    expect(SELECT_SYNDICATION_HIGH_EPSS_SQL).toContain("AND index_tier = 1");

    const db = new Database(":memory:");
    db.exec(`
      CREATE TABLE news_articles (
        slug TEXT, title TEXT, summary TEXT, verdict TEXT, category TEXT, severity TEXT, status TEXT, published_at TEXT
      );
      CREATE TABLE vulnerabilities (
        cve_id TEXT, title TEXT, description TEXT, cvss_score REAL, epss_score REAL,
        affected_vendor TEXT, affected_product TEXT, is_exploited_in_wild INTEGER,
        kev_due_date TEXT, severity TEXT, published_at TEXT, modified_at TEXT,
        provenance_state TEXT, index_tier INTEGER
      );
    `);
    db.prepare(`INSERT INTO vulnerabilities VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      "CVE-2026-9001", "Tier 1 KEV", "Verified RCE.", 9.8, 0.9, "Cisco", "IOS XE", 1, "2026-03-01",
      "CRITICAL", "2026-02-01T00:00:00Z", "2026-02-02T00:00:00Z", "AUTHORITATIVE_VERIFIED", 1,
    );
    db.prepare(`INSERT INTO vulnerabilities VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      "CVE-2026-9002", "Tier 2 KEV Stub", "Incomplete stub.", 9.8, 0.95, "Cisco", "IOS XE", 1, "2026-03-01",
      "CRITICAL", "2026-02-01T00:00:00Z", "2026-02-02T00:00:00Z", "AUTHORITATIVE_VERIFIED", 2,
    );

    const result = await loadSyndicationCandidates(
      sqliteAsD1(db) as unknown as D1Database,
      "https://zayron-x.co",
    );
    expect(result.source).toBe("d1");
    expect(result.candidates.map((c) => c.itemId)).toEqual(["cve:CVE-2026-9001"]);
  });

  test("/api/v1/health/pipeline telemetry filters KEV provenance, renames tier1_eligible_count, and degrades on SQL error", async () => {
    const db = new Database(":memory:");
    db.exec(`
      CREATE TABLE vulnerabilities (
        cve_id TEXT, provenance_state TEXT, cvss_score REAL, is_exploited_in_wild INTEGER,
        cwe_ids_json TEXT, affected_versions_json TEXT, fixed_versions_json TEXT,
        index_tier INTEGER, published_at TEXT, modified_at TEXT, updated_at TEXT
      );
      CREATE TABLE malware_reports (source TEXT, published_at TEXT);
      CREATE TABLE iocs (status TEXT, updated_at TEXT);
      CREATE TABLE detection_rules (kind TEXT, synced_at TEXT);
      CREATE TABLE telegram_dispatches (dispatched_at TEXT, status TEXT);
    `);
    const nowIso = "2026-11-28T00:00:00Z";
    db.prepare("INSERT INTO malware_reports VALUES ('openssf-osv', ?)").run(nowIso);
    db.prepare("INSERT INTO iocs VALUES ('ACTIVE', ?)").run(nowIso);
    db.prepare("INSERT INTO detection_rules VALUES ('cve', ?)").run(nowIso);
    db.prepare("INSERT INTO telegram_dispatches VALUES (?, 'SENT')").run(nowIso);
    db.prepare("INSERT INTO vulnerabilities VALUES (?,?,?,?,?,?,?,?,?,?,?)").run(
      "CVE-2026-1", "AUTHORITATIVE_VERIFIED", 9.8, 1, '["CWE-78"]', '["1.0"]', '["1.1"]', 1, nowIso, nowIso, nowIso,
    );
    db.prepare("INSERT INTO vulnerabilities VALUES (?,?,?,?,?,?,?,?,?,?,?)").run(
      "CVE-2026-2", "SYNTHETIC_UNVERIFIED", null, 1, "[]", "[]", "[]", 2, nowIso, nowIso, nowIso,
    );

    const fixedNow = Date.parse("2026-11-29T00:00:00Z");
    const okPayload = await buildPipelineHealthPayload(
      { DB: sqliteAsD1(db), METRICS: { writeDataPoint: () => {} } },
      fixedNow,
    );
    expect(okPayload.data.quality.quality_status).toBe("HEALTHY");
    expect(okPayload.data.quality.kev_total).toBe(1);
    expect(okPayload.data.quality.tier1_eligible_count).toBe(1);
    expect((okPayload.data.quality as Record<string, unknown>).tier1_indexed_count).toBeUndefined();
    expect(okPayload.data.quality.observability_metrics_bound).toBe(true);
    expect(okPayload.data.quality.telemetry_errors).toEqual([]);

    const brokenPayload = await buildPipelineHealthPayload(
      { DB: sqliteAsD1(db, ["cwe_ids_json"]) },
      fixedNow,
    );
    expect(brokenPayload.data.quality.quality_status).toBe("DEGRADED_TELEMETRY");
    expect(brokenPayload.data.quality.observability_metrics_bound).toBe(false);
    expect(brokenPayload.data.quality.telemetry_errors.length).toBeGreaterThan(0);
    expect(brokenPayload.data.healthy).toBe(false);
  });

  test("WAE normalizes dynamic routes and check-env-isolation flags prod WAE or tail bindings in preview", () => {
    expect(normalizeMetricRoute("/api/v1/vulnerabilities/CVE-2026-12345")).toBe("/api/v1/vulnerabilities/:cve");
    expect(normalizeMetricRoute("/api/v1/intelligence/CVE-2026-12345")).toBe("/api/v1/intelligence/:cve");
    expect(normalizeMetricRoute(`/api/v1/malware/${"a".repeat(64)}`)).toBe("/api/v1/malware/:hash");
    expect(normalizeMetricRoute("/api/v1/iocs/feed")).toBe("/api/v1/iocs/feed");

    const points: Array<Record<string, any>> = [];
    const dataset: AnalyticsEngineDatasetLike = { writeDataPoint: (point) => points.push(point as Record<string, any>) };
    recordMetricPoint(dataset, {
      kind: "api_request",
      route: "/api/v1/vulnerabilities/CVE-2026-99999",
      cache_status: "MISS",
      status_code: 200,
      duration_ms: 42,
    });
    expect(points[0].indexes).toEqual(["/api/v1/vulnerabilities/:cve"]);
    expect(points[0].blobs[1]).toBe("/api/v1/vulnerabilities/:cve");

    const opsTailToml = readFileSync("workers/ops-tail/wrangler.toml", "utf8");
    expect(opsTailToml).toContain("[env.preview]");
    expect(opsTailToml).toContain('name = "zayron-x-ops-tail-preview"');

    const tmp = mkdtempSync(path.join(tmpdir(), "zx-iso-"));
    try {
      mkdirSync(path.join(tmp, "workers/malware-validation"), { recursive: true });
      mkdirSync(path.join(tmp, ".github/workflows"), { recursive: true });
      mkdirSync(path.join(tmp, "workers/source-fabric/src"), { recursive: true });
      mkdirSync(path.join(tmp, "workers/ops-tail"), { recursive: true });
      mkdirSync(path.join(tmp, "workers/api"), { recursive: true });
      mkdirSync(path.join(tmp, "apps/web"), { recursive: true });
      writeFileSync(
        path.join(tmp, "workers/malware-validation/wrangler.toml"),
        'name="mv"\n[env.validation]\ndatabase_id="985bfcf9-9745-40d3-bd34-379ea00e4778"\nbucket_name="zayron-x-malware-validation-storage"\n',
      );
      writeFileSync(
        path.join(tmp, ".github/workflows/zayron-malware-validation.yml"),
        'url="https://zayron-x-malware-validation-validation.aabusabih.workers.dev"\n',
      );
      writeFileSync(path.join(tmp, "workers/source-fabric/wrangler.toml"), 'name="sf"\n');
      writeFileSync(path.join(tmp, "workers/source-fabric/src/index.ts"), "export default {};\n");
      writeFileSync(path.join(tmp, "workers/ops-tail/wrangler.toml"), '[env.preview]\nname="zayron-x-ops-tail-preview"\n');
      writeFileSync(
        path.join(tmp, "workers/api/wrangler.toml"),
        'name="zayron-x-api"\n[env.preview]\nname="zayron-x-api-preview"\ndataset = "zayron_pipeline_metrics"\n[[env.preview.tail_consumers]]\nservice = "zayron-x-ops-tail"\n',
      );
      writeFileSync(
        path.join(tmp, "apps/web/wrangler.jsonc"),
        JSON.stringify({
          name: "zayron-x-web-preview",
          vars: { ENVIRONMENT: "preview" },
          services: [{ binding: "API", service: "zayron-x-api-preview" }],
          env: { production: { name: "zayron-x-web", services: [{ binding: "API", service: "zayron-x-api" }] } },
        }),
      );
      const res = checkEnvIsolation(tmp);
      expect(res.ok).toBe(false);
      expect(res.errors).toContain("NON_PROD_ENV_BINDS_PROD_WAE_DATASET:workers/api/wrangler.toml#env.preview");
      expect(res.errors).toContain("NON_PROD_ENV_BINDS_PROD_TAIL_CONSUMER:workers/api/wrangler.toml#env.preview");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("audit-golden-100 live mode fetches detail payloads, SSR HTML, and sitemap eligibility", async () => {
    const fetchMock = async (input: string) => {
      if (input.endsWith("/vulnerabilities?limit=100")) {
        return new Response(
          JSON.stringify({ data: [{ cve_id: "CVE-2026-5555", title: "List stub", index_tier: 1 }] }),
          { status: 200 },
        );
      }
      if (input.includes("/api/v1/vulnerabilities/CVE-2026-5555")) {
        return new Response(
          JSON.stringify({
            data: {
              cve_id: "CVE-2026-5555",
              title: "Detail advisory",
              description: "Verified flaw.",
              affected_vendor: "Cisco",
              affected_product: "IOS XE",
              provenance_state: "AUTHORITATIVE_VERIFIED",
              cvss_score: 9.8,
              severity: "CRITICAL",
              priority: "P0",
              is_exploited_in_wild: 1,
              cwe_ids_json: '["CWE-78"]',
              affected_versions_json: '["17.9"]',
              fixed_versions_json: '["17.10"]',
              references_json: '[{"url":"https://nvd.nist.gov/vuln/detail/CVE-2026-5555"}]',
              strategic_brief_version: "v4",
              contributing_sources: ["NVD", "CISA KEV"],
              completeness_confidence: 0.9,
              published_at: "2026-01-01T00:00:00Z",
              modified_at: "2026-01-05T00:00:00Z",
              updated_at: "2026-11-28T00:00:00Z",
              index_tier: 1,
            },
          }),
          { status: 200 },
        );
      }
      if (input.endsWith("/sitemaps/vulnerabilities-1.xml")) {
        return new Response(
          "<urlset><url><loc>https://zayron-x.co/intelligence/vulnerabilities/CVE-2026-5555</loc></url></urlset>",
          { status: 200 },
        );
      }
      return new Response(
        `<html><head>
          <meta name="robots" content="index, follow" />
          <link rel="canonical" href="https://zayron-x.co/intelligence/vulnerabilities/CVE-2026-5555" />
          <script type="application/ld+json">{"@type":"TechArticle","datePublished":"2026-01-01T00:00:00Z","dateModified":"2026-11-28T00:00:00Z"}</script>
        </head></html>`,
        { status: 200 },
      );
    };

    const records = await loadLive("https://api.zayron-x.co/api/v1", {
      webBase: "https://zayron-x.co",
      fetchFn: fetchMock,
    });
    expect(records.length).toBe(1);
    const scored = scoreRecords(records);
    expect(scored.hard_failed).toBe(1);
    expect(scored.results[0].gates.date).toBe(false);
    expect(scored.results[0].failures).toContain("DATE_MODIFIED_SPOOFED");
  });
});

/* ── 8. 16D.2 — dossier-less Tier-1 detail & empty shard 404 ─────────────── */

describe("PHASE 16D.2 dossier-less CVE detail", () => {
  test("the canonical DTO keeps index_tier 1 for a verified row with no dossier", () => {
    const dto = buildVulnerabilityDto({
      cve_id: "CVE-2026-116141",
      provenance_state: "AUTHORITATIVE_VERIFIED",
      index_tier: 1,
      description: "Policy bypass in the UHDR decoder.",
      affected_vendor: "ImageMagick",
      cvss_score: 5.3,
      cwe_ids_json: '["CWE-400"]',
    });
    expect(dto.index_tier).toBe(1);
  });

  test("the collector fallback can no longer answer before a verified CVE row", () => {
    const api = readFileSync("workers/api/src/index.ts", "utf8");
    // The guard is what prevents stripping index_tier on the legacy path.
    expect(api).toContain("!canonicalCveExists && env.TELEGRAM_COLLECTOR_SERVICE");
    expect(api).toContain("index_tier: Number(vulnRow?.index_tier) === 1 ? 1 : 2,");
    expect(api).toContain("related_news: isCve ? await loadRelatedNews");
    // And the canonical DTO (used by /api/v1/vulnerabilities/:id) carries it.
    expect(api).toContain("applyVulnerabilityDto(vuln as Record<string, unknown>)");
  });

  test("the public-read projection preserves index_tier and related_news", () => {
    const projected = projectVulnerabilityReportPublicRead({
      intelligence_id: "CVE-2026-116141",
      publication_status: "PUBLISHED",
      index_tier: 1,
      related_news: [],
    } as Record<string, unknown>) as Record<string, unknown>;
    expect(projected.index_tier).toBe(1);
    expect(Array.isArray(projected.related_news)).toBe(true);
  });

  test("both detail render branches include the Direct Answer Summary", () => {
    const component = readFileSync("apps/web/app/components/VulnerabilityDetail.tsx", "utf8");
    expect((component.match(/<DirectAnswerSummary report=\{report\} \/>/g) || []).length).toBe(2);
  });
});

describe("PHASE 16D.2 out-of-range sitemap shards", () => {
  async function requestShard(path: string, upstreamStatus = 200): Promise<Response> {
    const original = globalThis.fetch;
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ items: [], has_more: false }), {
        status: upstreamStatus,
        headers: { "content-type": "application/json" },
      })) as unknown as typeof fetch;
    try {
      const url = new URL(path, "https://preview.test");
      const shard = path.replace("/sitemaps/", "");
      return await sitemapShardGET(new Request(url), { params: Promise.resolve({ shard }) });
    } finally {
      globalThis.fetch = original;
    }
  }

  test("malware-2.xml beyond the inventory is HTTP 404, never an empty 200 urlset", async () => {
    const response = await requestShard("/sitemaps/malware-2.xml");
    expect(response.status).toBe(404);
    expect(await response.text()).not.toContain("<urlset");
  });

  test("vulnerabilities-99.xml is HTTP 404 too", async () => {
    const response = await requestShard("/sitemaps/vulnerabilities-99.xml");
    expect(response.status).toBe(404);
  });

  test("an API 404 for an out-of-range shard propagates as 404, never 503", async () => {
    const response = await requestShard("/sitemaps/malware-2.xml", 404);
    expect(response.status).toBe(404);
  });

  test("the first shard still answers 200 (an empty inventory is not an error)", async () => {
    const response = await requestShard("/sitemaps/malware-1.xml");
    expect(response.status).toBe(200);
  });
});
