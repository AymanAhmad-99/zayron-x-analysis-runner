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

/** The two public HTML surfaces this policy governs (never XML feeds like rss.xml). */
export function isPublicVulnerabilityPath(pathname: string): boolean {
  const path = pathname.replace(/\/+$/, "");
  if (path === "/intelligence/vulnerabilities/rss.xml") return false;
  return path === "/intelligence/vulnerabilities" || path.startsWith("/intelligence/vulnerabilities/");
}

const RSS_FEED_PATH = "/intelligence/vulnerabilities/rss.xml";

function isFilteredIndexRequest(url: URL): boolean {
  const cleanPath = url.pathname.replace(/\/+$/, "") || "/";
  return (
    cleanPath === "/intelligence/vulnerabilities" &&
    (url.searchParams.has("q") || url.searchParams.has("severity"))
  );
}

function isAuthenticatedRequest(request: Request): boolean {
  return (
    Boolean(request.headers.get("authorization")) ||
    Boolean(request.headers.get("cookie")) ||
    Boolean(request.headers.get("x-api-key"))
  );
}

/**
 * PHASE 16D.1 — Pure post-render Cache-Control enforcer for public vulnerability
 * HTML responses (`apps/web/worker.ts` delegates every fetch response here).
 */
export function applyVulnerabilityHtmlCachePolicy(
  request: Request,
  response: Response,
): Response {
  const url = new URL(request.url);
  const cleanPath = url.pathname.replace(/\/+$/, "") || "/";
  if (cleanPath === RSS_FEED_PATH || cleanPath.endsWith(".xml")) {
    return response;
  }
  if (!isPublicVulnerabilityPath(cleanPath)) {
    return response;
  }
  const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
  if (contentType.includes("xml")) {
    return response;
  }
  if (response.status >= 300 && response.status < 400) {
    return response;
  }

  const robotsTag = (response.headers.get("x-robots-tag") ?? "").toLowerCase();
  const cacheControl =
    isFilteredIndexRequest(url) || robotsTag.includes("noindex")
      ? PRIVATE_HTML_CACHE_CONTROL
      : vulnerabilityHtmlCacheControl(response.status, {
          method: request.method,
          authenticated: isAuthenticatedRequest(request),
        });

  const headers = new Headers(response.headers);
  headers.set("Cache-Control", cacheControl);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
