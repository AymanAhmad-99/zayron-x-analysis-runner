/**
 * PHASE 15 STAGE 1.4 — last-known-good snapshot for crawl-facing XML.
 *
 * A sitemap shard that answers 5xx because D1/the API is momentarily down is
 * worse than a slightly stale one: Googlebot records the fetch error and backs
 * off the whole sitemap. So every successful build is written here, and a failed
 * rebuild replays the last good body (`stale-if-error`) instead of a 5xx.
 *
 * Store choice — Workers KV (binding `SITEMAP_SNAPSHOT`):
 *   - the web Worker has NO D1 binding (every datum arrives through the `API`
 *     service binding), so an "API-side table" would require a migration;
 *     migrations need written owner approval, KV needs none;
 *   - R2 would also work, but it means a bucket plus a binding for what is
 *     fewer than ten small text blobs — KV is the smaller store;
 *   - the KV free tier (100k reads/day, 1k writes/day) is far above the measured
 *     need: a write happens only on an edge-cache miss, at most ~10 shards ×
 *     ~34 colos per day (≈340), and reads follow the same miss path.
 *
 * Snapshots are per-path (`sitemap:/sitemaps/vulnerabilities-1.xml`). Preview and
 * production use SEPARATE namespaces because the bodies embed the site origin.
 */

export interface SnapshotStore {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
}

interface CloudflareWorkersModule {
  env?: { SITEMAP_SNAPSHOT?: SnapshotStore };
}

let storePromise: Promise<SnapshotStore | null> | null = null;

/** The `SITEMAP_SNAPSHOT` KV binding when running inside the Worker, else null. */
export function resolveSitemapSnapshotStore(): Promise<SnapshotStore | null> {
  if (!storePromise) {
    storePromise = (async () => {
      try {
        // Non-literal specifier: the bundler never tries to resolve a runtime-only module.
        const specifier = "cloudflare:workers";
        const mod = (await import(/* @vite-ignore */ specifier)) as unknown as CloudflareWorkersModule;
        return mod.env?.SITEMAP_SNAPSHOT ?? null;
      } catch {
        return null;
      }
    })();
  }
  return storePromise;
}

/** Stable key for a crawl-facing XML request; null when the URL is unusable. */
export function snapshotKey(request: Request | undefined): string | null {
  if (!request?.url) return null;
  try {
    const path = new URL(request.url).pathname;
    if (!path || path === "/") return null;
    return `sitemap:${path}`;
  } catch {
    return null;
  }
}

/** Last good body for this path, or null when nothing was ever stored. */
export async function readSitemapSnapshot(
  store: SnapshotStore | null,
  key: string | null,
): Promise<string | null> {
  if (!store || !key) return null;
  try {
    const value = await store.get(key);
    return typeof value === "string" && value.trim() !== "" ? value : null;
  } catch {
    return null;
  }
}

/** Records a successful body. Best-effort: a failed write never fails the response. */
export async function writeSitemapSnapshot(
  store: SnapshotStore | null,
  key: string | null,
  xml: string,
): Promise<boolean> {
  if (!store || !key || !xml.trim()) return false;
  try {
    await store.put(key, xml);
    return true;
  } catch {
    return false;
  }
}
