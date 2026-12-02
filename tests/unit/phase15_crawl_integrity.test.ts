import { describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import {
  CURATED_VULNERABILITY_SITEMAP_WHERE,
  curatedVulnerabilitySitemapWhere,
  formatCveSqlInList,
  loadLinkedThreatCves,
  sitemapCountQuery,
  sitemapRowsQuery,
} from "../../workers/api/src/sitemap";
import { robotsText } from "../../apps/web/app/lib/sitemap";
import { serveXmlWithEdgeCache } from "../../apps/web/app/lib/sitemapCache";
import type { SnapshotStore } from "../../apps/web/app/lib/sitemapSnapshot";

/**
 * PHASE 15 STAGE 1 — crawl-facing integrity.
 *
 * 1.2 every failure mode NARROWS the advertised set (exclude), never widens it.
 * 1.4 a failed shard rebuild replays the last-known-good body, never a 5xx.
 * 1.5 no production robots group contains a bare `Disallow: /`.
 */

const SHARD_URL = "https://zayron-x.co/sitemaps/vulnerabilities-1.xml";
const SNAPSHOT_KEY = "sitemap:/sitemaps/vulnerabilities-1.xml";

function fixtureDb(): Database {
  const db = new Database(":memory:");
  db.run(`CREATE TABLE vulnerabilities (
    cve_id TEXT, provenance_state TEXT, index_tier INTEGER,
    modified_at TEXT, published_at TEXT, kev_date_added TEXT
  )`);
  const insert = db.prepare(
    "INSERT INTO vulnerabilities (cve_id, provenance_state, index_tier, modified_at) VALUES (?, ?, ?, ?)",
  );
  // Advertised: verified AND tier 1 (the only combination the gate accepts).
  insert.run("CVE-2026-10001", "AUTHORITATIVE_VERIFIED", 1, "2026-11-01T00:00:00Z");
  insert.run("CVE-2026-10002", "AUTHORITATIVE_VERIFIED", 1, null);
  // Excluded: verified but Tier 2 (KEV stub), or tier 1 but unverified.
  insert.run("CVE-2026-10003", "AUTHORITATIVE_VERIFIED", 2, null);
  insert.run("CVE-2026-10004", "KERNEL_INFERRED", 1, null);
  // Excluded: no usable identifier at all.
  insert.run(null, "AUTHORITATIVE_VERIFIED", 1, null);
  insert.run("", "AUTHORITATIVE_VERIFIED", 1, null);
  return db;
}

function makeStore(initial: Record<string, string> = {}) {
  const map = new Map<string, string>(Object.entries(initial));
  const store: SnapshotStore = {
    async get(key) {
      return map.has(key) ? (map.get(key) as string) : null;
    },
    async put(key, value) {
      map.set(key, value);
    },
  };
  return { map, store };
}

describe("1.1/1.2 sitemap gate narrows, never widens", () => {
  test("gate has no OR union — a degraded input cannot re-open it", () => {
    expect(CURATED_VULNERABILITY_SITEMAP_WHERE).toContain("index_tier = 1");
    expect(CURATED_VULNERABILITY_SITEMAP_WHERE).toContain("provenance_state = 'AUTHORITATIVE_VERIFIED'");
    expect(CURATED_VULNERABILITY_SITEMAP_WHERE).not.toMatch(/\bOR\b/i);
  });

  test("the dead linkedCveIds parameter cannot change the predicate", () => {
    const withoutIds = curatedVulnerabilitySitemapWhere();
    const withIds = curatedVulnerabilitySitemapWhere(["CVE-2026-10003"]);
    expect(withIds).toBe(withoutIds);
    // A Tier-2 stub is still absent even when it is passed as "linked".
    const db = fixtureDb();
    const rows = db
      .query(sitemapRowsQuery("vulnerabilities", [], 10, 0, ["CVE-2026-10003"]).sql)
      .all(10, 0) as Array<{ id: string }>;
    expect(rows.map((r) => r.id)).not.toContain("CVE-2026-10003");
  });

  test("(a) advertised URL count equals the fixture rows that pass the gate", () => {
    const db = fixtureDb();
    const countQuery = sitemapCountQuery("vulnerabilities", []);
    const counted = db.query(countQuery.sql).get() as { total: number };
    const rows = db
      .query(sitemapRowsQuery("vulnerabilities", [], 10, 0).sql)
      .all(10, 0) as Array<{ id: string; updated_at: string | null }>;
    expect(counted.total).toBe(2);
    expect(rows.map((r) => r.id).sort()).toEqual(["CVE-2026-10001", "CVE-2026-10002"]);
  });

  test("(b) an empty loader result does not widen the set", async () => {
    const emptyDb = {
      prepare: () => ({ all: async () => ({ results: [] }) }),
    } as unknown as Pick<D1Database, "prepare">;
    const linked = await loadLinkedThreatCves(emptyDb, 1);
    expect(linked.allCves.size).toBe(0);
    expect(formatCveSqlInList(linked.allCves)).toBe(null);
    expect(curatedVulnerabilitySitemapWhere(linked.allCves)).toBe(CURATED_VULNERABILITY_SITEMAP_WHERE);
  });

  test("(c) a loader that throws rejects the request instead of serving a wider set", async () => {
    const brokenDb = {
      prepare: () => {
        throw new Error("D1 unavailable");
      },
    } as unknown as Pick<D1Database, "prepare">;
    await expect(loadLinkedThreatCves(brokenDb, 1)).rejects.toThrow("D1 unavailable");
  });
});

describe("1.4 last-known-good sitemap snapshots", () => {
  test("a failing rebuild serves the stored snapshot, not a 5xx", async () => {
    const { store } = makeStore({ [SNAPSHOT_KEY]: "<urlset>previous</urlset>" });
    const response = await serveXmlWithEdgeCache(
      new Request(SHARD_URL),
      async () => ({ status: 503, body: "Sitemap feed temporarily unavailable" }),
      { store },
    );
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("<urlset>previous</urlset>");
    expect(response.headers.get("X-Zayron-Sitemap-Source")).toBe("snapshot");
    expect(response.headers.get("Cache-Control")).toContain("max-age=60");
  });

  test("with no snapshot the outage still reports 503 + Retry-After", async () => {
    const { store } = makeStore();
    const response = await serveXmlWithEdgeCache(
      new Request(SHARD_URL),
      async () => ({ status: 503, body: "Sitemap feed temporarily unavailable", retryAfter: "1800" }),
      { store },
    );
    expect(response.status).toBe(503);
    expect(response.headers.get("Retry-After")).toBe("1800");
    expect(response.headers.get("Cache-Control")).toBe("no-store");
  });

  test("a successful build refreshes the snapshot", async () => {
    const { store, map } = makeStore();
    const response = await serveXmlWithEdgeCache(
      new Request(SHARD_URL),
      async () => ({ status: 200, body: "<?xml version=\"1.0\"?><urlset/>" }),
      { store },
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("X-Zayron-Sitemap-Source")).toBe(null);
    expect(map.get(SNAPSHOT_KEY)).toBe('<?xml version="1.0"?><urlset/>');
  });

  test("a 404 shard is never replaced by a snapshot", async () => {
    const { store, map } = makeStore({ [SNAPSHOT_KEY]: "<urlset>previous</urlset>" });
    const response = await serveXmlWithEdgeCache(
      new Request("https://zayron-x.co/sitemaps/vulnerabilities-9.xml"),
      async () => ({ status: 404, body: "Not Found" }),
      { store },
    );
    expect(response.status).toBe(404);
    expect(map.has("sitemap:/sitemaps/vulnerabilities-9.xml")).toBe(false);
  });
});

describe("1.5 robots.txt groups", () => {
  const production = robotsText(false, "https://zayron-x.co");

  test("no production group carries a bare Disallow: /", () => {
    const lines = production.split("\n").map((line) => line.trim()).filter(Boolean);
    expect(lines).not.toContain("Disallow: /");
    for (const line of lines.filter((l) => l.toLowerCase().startsWith("disallow:"))) {
      // Every disallow is path-scoped, e.g. /api/ — never the whole site.
      expect(line).toMatch(/^Disallow: \/\S+$/);
    }
  });

  test("production advertises the sitemap index and the news sitemap", () => {
    expect(production).toContain("Allow: /");
    expect(production).toContain("Sitemap: https://zayron-x.co/sitemap.xml");
    expect(production).toContain("Sitemap: https://zayron-x.co/sitemaps/news.xml");
  });
});
