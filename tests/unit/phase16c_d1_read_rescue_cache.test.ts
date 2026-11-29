/**
 * PHASE 16C — D1 read rescue, covering indexes and unified edge cache.
 *
 * Everything here is local: an in-memory SQLite database built from the real
 * migration file and the real query builders, plus an injected Cache API double.
 * No network, no wrangler, no remote D1.
 */

import { afterEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { readFileSync } from "node:fs";
import {
  withSecurityBoundary,
  type BoundaryEnv,
  type RateLimitPolicy,
  type RateLimitResult,
} from "../../workers/api/src/security";
import { EDGE_CACHE_STATUS_HEADER, edgeCacheRequest, type EdgeCacheLike } from "../../workers/api/src/edgeCache";
import { curatedVulnerabilitySitemapWhere } from "../../workers/api/src/sitemap";
import {
  decodeVulnerabilityCursor,
  encodeVulnerabilityCursor,
  VULNERABILITY_KEYSET_ORDER_BY,
  VULNERABILITY_LIST_COLUMNS,
  VULNERABILITY_LIST_ORDER_BY,
  VULNERABILITY_LIST_WHERE,
  vulnerabilityCountCacheRequest,
  vulnerabilityKeysetPredicate,
} from "../../workers/api/src/vulnerabilityRead";
import {
  isPublicVulnerabilityPath,
  PRIVATE_HTML_CACHE_CONTROL,
  PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL,
  vulnerabilityHtmlCacheControl,
} from "../../apps/web/app/lib/ssrCachePolicy";

const MIGRATION = "db/migrations/0045_vuln_read_rescue_indexes.sql";

const BASE_SCHEMA = `
CREATE TABLE vulnerabilities (
  id TEXT PRIMARY KEY,
  cve_id TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  severity TEXT NOT NULL,
  cvss_score REAL,
  cvss_vector TEXT,
  epss_score REAL,
  is_exploited_in_wild INTEGER NOT NULL DEFAULT 0,
  affected_vendor TEXT,
  affected_product TEXT,
  patch_url TEXT,
  published_at TEXT,
  created_at TEXT NOT NULL DEFAULT '2026-01-01T00:00:00Z',
  updated_at TEXT NOT NULL DEFAULT '2026-01-01T00:00:00Z',
  provenance_state TEXT NOT NULL DEFAULT 'AUTHORITATIVE_VERIFIED',
  provenance_source TEXT,
  provenance_updated_at TEXT,
  epss_percentile REAL,
  affected_versions_json TEXT NOT NULL DEFAULT '[]',
  fixed_versions_json TEXT NOT NULL DEFAULT '[]',
  kev_due_date TEXT,
  strategic_brief_json TEXT,
  strategic_brief_version TEXT,
  strategic_brief_generated_at TEXT,
  vuln_status TEXT,
  cwe_ids_json TEXT,
  references_json TEXT,
  cvss_source_provider TEXT,
  cvss_source_type TEXT,
  ssvc_json TEXT,
  public_poc_status TEXT,
  poc_validation TEXT,
  poc_references_json TEXT,
  in_the_wild_exploitation TEXT,
  modified_at TEXT,
  last_checked_at TEXT,
  previous_epss REAL,
  epss_delta REAL,
  kev_date_added TEXT,
  known_ransomware_campaign_use TEXT
);
CREATE UNIQUE INDEX vulnerabilities_cve_id_unique ON vulnerabilities(cve_id);
CREATE INDEX idx_vulnerabilities_cve_id ON vulnerabilities(cve_id);
CREATE TABLE cve_pocs (id TEXT PRIMARY KEY, cve_id TEXT NOT NULL);
CREATE TABLE detection_rules (id TEXT PRIMARY KEY, kind TEXT, match_key TEXT);
CREATE TABLE threat_actors (slug TEXT, cves_json TEXT);
CREATE TABLE news_articles (id TEXT PRIMARY KEY, status TEXT);
CREATE TABLE entity_mentions (news_id TEXT, entity_type TEXT, entity_slug TEXT);
`;

function buildDatabase(): Database {
  const db = new Database(":memory:");
  db.exec(BASE_SCHEMA);
  db.exec(readFileSync(MIGRATION, "utf8"));
  return db;
}

function insertVuln(
  db: Database,
  cve: string,
  values: Partial<{
    cvss: number | null;
    epss: number | null;
    kev: number;
    state: string;
    description: string;
    kevDue: string | null;
  }> = {},
): void {
  db.query(
    `INSERT INTO vulnerabilities
       (id, cve_id, title, description, severity, cvss_score, epss_score, is_exploited_in_wild,
        provenance_state, kev_due_date, strategic_brief_json, references_json, poc_references_json, ssvc_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    `vuln_${cve.toLowerCase()}`,
    cve,
    `${cve} Advisory`,
    values.description ?? `${cve} description`,
    values.cvss == null ? "PENDING_CVSS" : "CRITICAL",
    values.cvss ?? null,
    values.epss ?? null,
    values.kev ?? 0,
    values.state ?? "AUTHORITATIVE_VERIFIED",
    values.kevDue ?? null,
    JSON.stringify({ big: "x".repeat(2000) }),
    JSON.stringify([{ url: "https://example.test" }]),
    JSON.stringify([]),
    JSON.stringify({}),
  );
}

describe("PHASE 16C — migration 0045 (materialized flags + covering indexes)", () => {
  test("adds the flags, backfills them and keeps the cve_id uniqueness guard", () => {
    // Build the schema, land the evidence, THEN apply the real migration so the
    // backfill itself — not a hand-copied UPDATE — is what is being proven.
    const db = new Database(":memory:");
    db.exec(BASE_SCHEMA);
    insertVuln(db, "CVE-2026-0001", { cvss: 9.8, epss: 0.5, kev: 1 });
    insertVuln(db, "CVE-2026-0002", { state: "UNVERIFIED" });
    insertVuln(db, "CVE-2026-0003", { cvss: 6.1 });

    db.query("INSERT INTO cve_pocs (id, cve_id) VALUES ('poc1', 'CVE-2026-0003')").run();
    db.query("INSERT INTO detection_rules (id, kind, match_key) VALUES ('r1', 'cve', 'CVE-2026-0003')").run();
    db.query("INSERT INTO threat_actors (slug, cves_json) VALUES ('apt-x', '[\"CVE-2026-0003\"]')").run();
    db.query("INSERT INTO news_articles (id, status) VALUES ('news1', 'PUBLISHED')").run();
    db.query(
      "INSERT INTO entity_mentions (news_id, entity_type, entity_slug) VALUES ('news1', 'cve', 'CVE-2026-0003')",
    ).run();
    db.exec(readFileSync(MIGRATION, "utf8"));

    const rows = db.query(
      "SELECT cve_id, has_poc, has_detection_rule, has_actor_link, has_news_link, index_tier FROM vulnerabilities ORDER BY cve_id",
    ).all() as Array<Record<string, number | string>>;
    expect(rows).toEqual([
      { cve_id: "CVE-2026-0001", has_poc: 0, has_detection_rule: 0, has_actor_link: 0, has_news_link: 0, index_tier: 1 },
      { cve_id: "CVE-2026-0002", has_poc: 0, has_detection_rule: 0, has_actor_link: 0, has_news_link: 0, index_tier: 2 },
      { cve_id: "CVE-2026-0003", has_poc: 1, has_detection_rule: 1, has_actor_link: 1, has_news_link: 1, index_tier: 1 },
    ]);

    const indexes = (db.query("PRAGMA index_list('vulnerabilities')").all() as Array<{ name: string }>).map(
      (row) => row.name,
    );
    expect(indexes).toContain("idx_vulnerabilities_triage_order");
    expect(indexes).toContain("idx_vulnerabilities_curated_tier");
    expect(indexes).toContain("idx_vulnerabilities_kev_enrich_queue");
    expect(indexes).toContain("vulnerabilities_cve_id_unique");
    // The plain duplicate of the unique cve_id index is gone.
    expect(indexes).not.toContain("idx_vulnerabilities_cve_id");

    db.close();
  });
});

describe("PHASE 16C — hot list query plan", () => {
  test("the ordered page is an index SEARCH with no correlated EXISTS and no TEMP B-TREE", () => {
    const db = buildDatabase();
    for (let i = 0; i < 20; i += 1) {
      insertVuln(db, `CVE-2026-11${String(i).padStart(2, "0")}`, { cvss: 5 + (i % 5), epss: i / 100 });
    }
    const sql = `SELECT ${VULNERABILITY_LIST_COLUMNS} FROM vulnerabilities WHERE ${VULNERABILITY_LIST_WHERE} ORDER BY ${VULNERABILITY_LIST_ORDER_BY} LIMIT 25 OFFSET 0`;
    expect(sql).not.toContain("SELECT *");
    expect(sql).not.toContain("EXISTS (");
    const plan = (db.query(`EXPLAIN QUERY PLAN ${sql}`).all() as Array<{ detail: string }>)
      .map((row) => row.detail)
      .join("\n");
    expect(plan).toContain("USING INDEX idx_vulnerabilities_triage_order");
    expect(plan).not.toContain("TEMP B-TREE");
    db.close();
  });

  test("the curated sitemap gate has no correlated EXISTS and still reads an index", () => {
    const db = buildDatabase();
    insertVuln(db, "CVE-2026-2001", { cvss: 9.1 });
    const where = curatedVulnerabilitySitemapWhere();
    expect(where).not.toContain("EXISTS");
    const sql = `SELECT cve_id AS id FROM vulnerabilities WHERE ${where} ORDER BY cve_id ASC LIMIT 2000 OFFSET 0`;
    const plan = (db.query(`EXPLAIN QUERY PLAN ${sql}`).all() as Array<{ detail: string }>)
      .map((row) => row.detail)
      .join("\n");
    expect(plan).toMatch(/USING (COVERING )?INDEX/);
    expect(plan).not.toContain("CORRELATED");
    db.close();
  });
});

describe("PHASE 16C — slim list payload", () => {
  test("the list projection omits every multi-KB JSON blob", () => {
    for (const blob of ["strategic_brief_json", "references_json", "poc_references_json", "ssvc_json"]) {
      expect(VULNERABILITY_LIST_COLUMNS).not.toContain(blob);
    }
    const db = buildDatabase();
    insertVuln(db, "CVE-2026-3001", { cvss: 8.2, description: "d".repeat(4000) });
    const row = db.query(
      `SELECT ${VULNERABILITY_LIST_COLUMNS} FROM vulnerabilities WHERE ${VULNERABILITY_LIST_WHERE} LIMIT 1`,
    ).get() as Record<string, unknown>;
    const keys = Object.keys(row);
    for (const blob of ["strategic_brief_json", "references_json", "poc_references_json", "ssvc_json"]) {
      expect(keys).not.toContain(blob);
    }
    // The description is bounded so a list card cannot ship a dossier body.
    expect(String(row.description).length).toBe(600);
    db.close();
  });
});

describe("PHASE 16C — unified edge cache key", () => {
  test("service-binding and public requests produce the exact same key", () => {
    const internal = edgeCacheRequest(
      new Request("https://api.internal/api/v1/vulnerabilities?limit=25&offset=0"),
    );
    const publicOrigin = edgeCacheRequest(
      new Request("https://zayron-x.co/api/v1/vulnerabilities?offset=0&limit=25"),
    );
    expect(internal.url).toBe(publicOrigin.url);
    expect(internal.url).toBe("https://zayron-x.co/api/v1/vulnerabilities?limit=25&offset=0");
  });

  test("a preview host is never collapsed into the canonical production key", () => {
    const previewHost = edgeCacheRequest(
      new Request("https://zayron-x-api-preview.aabusabih.workers.dev/api/v1/vulnerabilities"),
    );
    expect(previewHost.url).toContain("zayron-x-api-preview");
    const internal = edgeCacheRequest(new Request("https://api.internal/api/v1/vulnerabilities"));
    expect(internal.url).toBe("https://zayron-x.co/api/v1/vulnerabilities");
  });

  test("the count cache key is per filter bucket, not per page", () => {
    const a = vulnerabilityCountCacheRequest(new URL("https://zayron-x.co/api/v1/vulnerabilities?limit=25&offset=0&severity=HIGH"));
    const b = vulnerabilityCountCacheRequest(new URL("https://zayron-x.co/api/v1/vulnerabilities?offset=75&limit=25&severity=HIGH&cursor=abc"));
    expect(a.url).toBe(b.url);
    const c = vulnerabilityCountCacheRequest(new URL("https://zayron-x.co/api/v1/vulnerabilities?severity=CRITICAL"));
    expect(c.url).not.toBe(a.url);
  });
});

// ── boundary doubles ─────────────────────────────────────────────────────

const BOUNDARY_ENV = {
  ENVIRONMENT: "production",
  ALLOWED_ORIGINS: "https://zayron-x.co,https://www.zayron-x.co",
  PUBLIC_EDGE_CACHE_TTL_SECONDS: "3600",
} as BoundaryEnv;

function memoryCache(seed?: Record<string, Response>) {
  const store = new Map<string, Response>(Object.entries(seed ?? {}));
  const cache: EdgeCacheLike = {
    async match(request) {
      const hit = store.get(request.url);
      return hit ? hit.clone() : undefined;
    },
    async put(request, response) {
      store.set(request.url, response.clone());
    },
  };
  return { cache, store };
}

function countingLimiter() {
  const state = { calls: 0 };
  const limiter = {
    check(_key: string, _policy: RateLimitPolicy): RateLimitResult {
      state.calls += 1;
      return { allowed: true, retryAfterSeconds: 0, remaining: 99, source: "memory" };
    },
  };
  return { limiter, calls: () => state.calls };
}

function publicResponse(): Response {
  return new Response(JSON.stringify({ data: [] }), {
    status: 200,
    headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=300, s-maxage=300" },
  });
}

interface BoundaryResult {
  response: Response;
  dispatchCalls: number;
}

async function runBoundary(
  request: Request,
  options: { cache: EdgeCacheLike | null; limiter?: { check(key: string, policy: RateLimitPolicy): RateLimitResult } },
): Promise<BoundaryResult> {
  const pending: Array<Promise<unknown>> = [];
  const state = { dispatch: 0 };
  const response = await withSecurityBoundary(
    request,
    BOUNDARY_ENV,
    async () => {
      state.dispatch += 1;
      return publicResponse();
    },
    options.limiter as never,
    { cache: options.cache, waitUntil: (promise) => pending.push(promise) },
  );
  await Promise.all(pending);
  return { response, dispatchCalls: state.dispatch };
}

describe("PHASE 16C — cache diagnostics and zero write amplification", () => {
  test("a HIT answers X-Zayron-Cache: HIT without the handler or the rate limiter", async () => {
    const request = new Request("https://zayron-x.co/api/v1/vulnerabilities");
    const { cache } = memoryCache({
      [edgeCacheRequest(request).url]: new Response(JSON.stringify({ data: ["cached"] }), {
        status: 200,
        headers: { "Content-Type": "application/json", "Cache-Control": "public, s-maxage=3600" },
      }),
    });
    const limiter = countingLimiter();
    const result = await runBoundary(request, { cache, limiter: limiter.limiter });
    expect(result.response.headers.get(EDGE_CACHE_STATUS_HEADER)).toBe("HIT");
    expect(result.dispatchCalls).toBe(0);
    expect(limiter.calls()).toBe(0);
  });

  test("a trusted internal SSR MISS skips the D1 rate-limit write and reports MISS", async () => {
    const { cache } = memoryCache();
    const limiter = countingLimiter();
    const result = await runBoundary(
      new Request("https://api.internal/api/v1/vulnerabilities"),
      { cache, limiter: limiter.limiter },
    );
    expect(result.response.headers.get(EDGE_CACHE_STATUS_HEADER)).toBe("MISS");
    expect(limiter.calls()).toBe(0);
    expect(result.dispatchCalls).toBe(1);
  });

  test("an external MISS still consumes the rate limiter", async () => {
    const { cache } = memoryCache();
    const limiter = countingLimiter();
    const result = await runBoundary(
      new Request("https://zayron-x.co/api/v1/vulnerabilities"),
      { cache, limiter: limiter.limiter },
    );
    expect(result.response.headers.get(EDGE_CACHE_STATUS_HEADER)).toBe("MISS");
    expect(limiter.calls()).toBe(1);
  });
});

describe("PHASE 16C — web SSR cache policy", () => {
  test("anonymous 200 is shared; 503, POST and authenticated are never stored", () => {
    expect(vulnerabilityHtmlCacheControl(200)).toBe(PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL);
    expect(vulnerabilityHtmlCacheControl(200, { method: "HEAD" })).toBe(PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL);
    expect(vulnerabilityHtmlCacheControl(503)).toBe(PRIVATE_HTML_CACHE_CONTROL);
    expect(vulnerabilityHtmlCacheControl(500)).toBe(PRIVATE_HTML_CACHE_CONTROL);
    expect(vulnerabilityHtmlCacheControl(200, { method: "POST" })).toBe(PRIVATE_HTML_CACHE_CONTROL);
    expect(vulnerabilityHtmlCacheControl(200, { authenticated: true })).toBe(PRIVATE_HTML_CACHE_CONTROL);
    expect(PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL).toBe("public, s-maxage=300, stale-while-revalidate=3600");
    expect(isPublicVulnerabilityPath("/intelligence/vulnerabilities")).toBe(true);
    expect(isPublicVulnerabilityPath("/intelligence/vulnerabilities/CVE-2026-0001")).toBe(true);
    expect(isPublicVulnerabilityPath("/intelligence/vulnerabilitiesx")).toBe(false);
  });

  test("next.config defers vulnerability HTML Cache-Control to the status-aware runtime policy", () => {
    const config = readFileSync("apps/web/next.config.ts", "utf8");
    expect(config).not.toContain('source: "/intelligence/vulnerabilities"');
    expect(config).not.toContain('source: "/intelligence/vulnerabilities/:path*"');
    expect(config).not.toContain("PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL");
    const worker = readFileSync("apps/web/worker.ts", "utf8");
    expect(worker).toContain("applyVulnerabilityHtmlCachePolicy");
    const policy = readFileSync("apps/web/app/lib/ssrCachePolicy.ts", "utf8");
    expect(policy).toContain("vulnerabilityHtmlCacheControl");
    expect(policy).toContain("isPublicVulnerabilityPath");
  });
});

describe("PHASE 16C — keyset cursor pagination", () => {
  test("pages cover every row exactly once with no duplicates or gaps", () => {
    const db = buildDatabase();
    const expected: string[] = [];
    for (let i = 0; i < 11; i += 1) {
      const cve = `CVE-2026-40${String(i).padStart(2, "0")}`;
      expected.push(cve);
      insertVuln(db, cve, {
        cvss: 4 + (i % 6),
        epss: i % 3 === 0 ? null : (100 - i) / 100,
        kev: i === 4 ? 1 : 0,
      });
    }
    // One PoC + one rule force some rows ahead of others in the triage order.
    db.query("INSERT INTO cve_pocs (id, cve_id) VALUES ('poc', 'CVE-2026-4007')").run();
    db.query("INSERT INTO detection_rules (id, kind, match_key) VALUES ('rule', 'cve', 'CVE-2026-4009')").run();
    db.exec(`
      UPDATE vulnerabilities SET has_poc = CASE WHEN EXISTS (SELECT 1 FROM cve_pocs p WHERE p.cve_id = vulnerabilities.cve_id) THEN 1 ELSE 0 END;
      UPDATE vulnerabilities SET has_detection_rule = CASE WHEN EXISTS (SELECT 1 FROM detection_rules d WHERE d.kind = 'cve' AND d.match_key = vulnerabilities.cve_id) THEN 1 ELSE 0 END;
    `);

    const collect = (cursor: ReturnType<typeof decodeVulnerabilityCursor>): {
      ids: string[];
      next: string | null;
    } => {
      const where = VULNERABILITY_LIST_WHERE;
      let sql: string;
      const params: Array<number | string> = [];
      if (cursor) {
        const keyset = vulnerabilityKeysetPredicate(cursor);
        sql = `SELECT ${VULNERABILITY_LIST_COLUMNS} FROM vulnerabilities WHERE ${where} AND ${keyset.sql} ORDER BY ${VULNERABILITY_KEYSET_ORDER_BY} LIMIT ?`;
        params.push(...keyset.params, 4);
      } else {
        sql = `SELECT ${VULNERABILITY_LIST_COLUMNS} FROM vulnerabilities WHERE ${where} ORDER BY ${VULNERABILITY_LIST_ORDER_BY} LIMIT ? OFFSET ?`;
        params.push(4, 0);
      }
      const rows = db.query(sql).all(...params) as Array<Record<string, unknown>>;
      const hasMore = rows.length > 3;
      const page = rows.slice(0, 3);
      return {
        ids: page.map((row) => String(row.cve_id)),
        next: hasMore && page.length > 0 ? encodeVulnerabilityCursor(page[page.length - 1]) : null,
      };
    };

    const seen: string[] = [];
    let cursor = null as ReturnType<typeof decodeVulnerabilityCursor>;
    for (let page = 0; page < 10; page += 1) {
      const result = collect(cursor);
      seen.push(...result.ids);
      if (!result.next) break;
      cursor = decodeVulnerabilityCursor(result.next);
      expect(cursor).not.toBeNull();
    }

    expect(seen).toHaveLength(expected.length);
    expect(new Set(seen).size).toBe(expected.length);
    expect([...seen].sort()).toEqual([...expected].sort());
    db.close();
  });

  test("a malformed cursor is rejected rather than silently offsetting", () => {
    expect(decodeVulnerabilityCursor("not-a-cursor")).toBeNull();
    expect(decodeVulnerabilityCursor(null)).toBeNull();
    expect(decodeVulnerabilityCursor(btoa(JSON.stringify({ c: "CVE-2026-1" })))).toBeNull();
  });
});

// Restore any global the boundary may have touched (defensive; it uses no fetch).
const ORIGINAL_FETCH = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = ORIGINAL_FETCH;
});
