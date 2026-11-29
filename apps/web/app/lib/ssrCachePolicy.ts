/**
 * PHASE 16C — SSR cache policy for the public vulnerability surface.
 *
 * `/intelligence/vulnerabilities` and `/intelligence/vulnerabilities/[id]` used
 * to reach the browser with `Cache-Control: no-store, must-revalidate`, so every
 * crawler hit re-rendered the page and re-read the API. An anonymous, successful
 * GET is a shared object: it belongs in the edge cache for the same 300s window
 * the API uses, with an hour of stale-while-revalidate.
 *
 * The error path is deliberately the opposite: a 503/500 must never be stored,
 * and a mutation or an authenticated/personalized response is never shared.
 */

export const PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL =
  "public, s-maxage=300, stale-while-revalidate=3600";

export const PRIVATE_HTML_CACHE_CONTROL = "private, no-store";

export interface VulnerabilityCacheContext {
  method?: string;
  authenticated?: boolean;
}

/**
 * Resolve the Cache-Control value for a vulnerability page response.
 * Only an anonymous GET/HEAD with status 200 is cacheable; everything else is
 * `private, no-store`, which is what keeps a transient 503 out of the CDN.
 */
export function vulnerabilityHtmlCacheControl(
  status: number,
  context: VulnerabilityCacheContext = {},
): string {
  const method = (context.method ?? "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD") return PRIVATE_HTML_CACHE_CONTROL;
  if (context.authenticated) return PRIVATE_HTML_CACHE_CONTROL;
  return status === 200 ? PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL : PRIVATE_HTML_CACHE_CONTROL;
}

/** The two public HTML surfaces this policy governs. */
export function isPublicVulnerabilityPath(pathname: string): boolean {
  const path = pathname.replace(/\/+$/, "");
  return path === "/intelligence/vulnerabilities" || path.startsWith("/intelligence/vulnerabilities/");
}
