import { SITEMAP_CACHE_CONTROL, SITEMAP_XML_CONTENT_TYPE } from "./sitemap";
import {
  readSitemapSnapshot,
  resolveSitemapSnapshotStore,
  snapshotKey,
  writeSitemapSnapshot,
  type SnapshotStore,
} from "./sitemapSnapshot";

/**
 * PHASE 9C — Cloudflare edge cache shield for XML sitemaps.
 *
 * Uses `caches.default` when running in the Cloudflare Workers runtime so warm
 * Googlebot `GET` and `HEAD` requests answer in <30ms instead of re-running
 * multi-endpoint D1 fan-outs on every crawl. Fails open when `caches` is
 * absent (local Node/Bun tests).
 *
 * PHASE 15 STAGE 1.4 — a failed rebuild (5xx) now replays the last-known-good
 * body from KV instead of telling Googlebot the sitemap is unavailable. Only
 * when no snapshot exists does the 503 (with `Retry-After`) still surface.
 */

/** Stale bodies are usable but must be refreshed quickly once the API returns. */
const STALE_CACHE_CONTROL = "public, max-age=60, s-maxage=120, stale-while-revalidate=86400";

export interface ServeXmlOptions {
  /** Test seam: an explicit snapshot store instead of the Worker KV binding. */
  store?: SnapshotStore | null;
}

export async function serveXmlWithEdgeCache(
  request: Request | undefined,
  buildXml: () => Promise<{ status: number; body: string; retryAfter?: string }>,
  options?: ServeXmlOptions,
): Promise<Response> {
  const isHead = request?.method?.toUpperCase() === "HEAD";
  const cache = (globalThis as unknown as { caches?: { default?: Cache } }).caches?.default;
  const cacheKey = request?.url ? new Request(request.url, { method: "GET" }) : null;

  if (cache && cacheKey) {
    try {
      const hit = await cache.match(cacheKey);
      if (hit && hit.status === 200) {
        const headers = new Headers(hit.headers);
        if (isHead) return new Response(null, { status: 200, headers });
        return new Response(hit.body, { status: 200, headers });
      }
    } catch {
      /* ignore cache read failure */
    }
  }

  const key = snapshotKey(request);
  const store = options?.store ?? (key ? await resolveSitemapSnapshotStore() : null);

  const built = await buildXml();

  // Only a server-side failure may be replaced by a stale body: a 404 means the
  // shard genuinely does not exist and must stay 404.
  if (built.status >= 500) {
    const stale = await readSitemapSnapshot(store, key);
    if (stale) {
      const staleXml = stale.replace(/^\uFEFF/, "").trimStart();
      const headers = new Headers({
        "Content-Type": SITEMAP_XML_CONTENT_TYPE,
        "Cache-Control": STALE_CACHE_CONTROL,
        "Content-Length": String(new TextEncoder().encode(staleXml).byteLength),
        // Observability: this response is a replayed snapshot, not a fresh build.
        "X-Zayron-Sitemap-Source": "snapshot",
      });
      if (cache && cacheKey) {
        try {
          await cache.put(cacheKey, new Response(staleXml, { status: 200, headers: new Headers(headers) }));
        } catch {
          /* ignore cache write failure */
        }
      }
      return new Response(isHead ? null : staleXml, { status: 200, headers });
    }

    const errorHeaders: Record<string, string> = {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    };
    if (built.status === 503) {
      // PHASE 17.08 — a shard may ask for a longer back-off than the default.
      errorHeaders["Retry-After"] = built.retryAfter ?? "300";
    }
    return new Response(isHead ? null : built.body, {
      status: built.status,
      headers: errorHeaders,
    });
  }

  if (built.status !== 200) {
    return new Response(isHead ? null : built.body, {
      status: built.status,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  const cleanXml = built.body.replace(/^\uFEFF/, "").trimStart();
  const byteLength = new TextEncoder().encode(cleanXml).byteLength;
  const headers = new Headers({
    "Content-Type": SITEMAP_XML_CONTENT_TYPE,
    "Cache-Control": SITEMAP_CACHE_CONTROL,
    "Content-Length": String(byteLength),
  });

  if (cache && cacheKey) {
    try {
      await cache.put(cacheKey, new Response(cleanXml, { status: 200, headers: new Headers(headers) }));
    } catch {
      /* ignore cache write failure */
    }
  }

  // Refresh last-known-good AFTER the body is settled; never blocks the response.
  if (store && key) {
    await writeSitemapSnapshot(store, key, cleanXml);
  }

  return new Response(isHead ? null : cleanXml, { status: 200, headers });
}
