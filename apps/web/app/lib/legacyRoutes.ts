/**
 * PHASE 16D.3 — dependency-free legacy routing table.
 *
 * Extracted from `middleware.ts` so the retirement decisions (410 vs 301) are
 * provable in a plain bun test without importing the Next.js edge runtime.
 * `middleware.ts` remains the only place that turns these decisions into a
 * response.
 */

export const LEGACY_GONE_STATUS = 410;

/** Headers for a retired path: a crawler must drop it, never keep it cached forever. */
export const LEGACY_GONE_HEADERS: Record<string, string> = {
  "Content-Type": "text/plain; charset=utf-8",
  "X-Robots-Tag": "noindex, nofollow",
  "Cache-Control": "public, max-age=86400",
};

/**
 * Phase 6 + Phase 12 — permanent path consolidation.
 *
 * Institutional documents moved to canonical top-level routes, legacy actor/trust
 * aliases consolidated onto canonical routes, and single-segment malware report
 * aliases permanently redirect to `/malware/intelligence/reports/:id`.
 */
export const PATH_REDIRECTS: Record<string, string> = {
  "/ai-policy": "/methodology",
  "/legal/ai": "/methodology",
  "/legal/privacy": "/privacy",
  "/legal/cookies": "/cookies",
  "/legal/security": "/security",
  "/legal/vulnerability-disclosure": "/security",
  "/legal/terms": "/legal",
  // PHASE 16D.3 — the retired acceptable-use page is a section of the canonical
  // terms document; a 301 keeps its accumulated link equity on `/legal`.
  "/acceptable-use": "/legal",
  "/company/about": "/about",
  "/company/trust": "/security",
  "/intelligence/actors": "/intelligence/threat-actors",
  // `/malware` is the institutional entry point for malware dossiers; the dossier
  // library itself lives under the intelligence tree.
  "/malware": "/intelligence/malware",
};

export function normalizePath(pathname: string): string {
  if (pathname.length > 1 && pathname.endsWith("/")) return pathname.replace(/\/+$/, "");
  return pathname;
}

/**
 * Retired URL families that must answer `410 Gone` instead of `404`, so Googlebot
 * drops them from the index immediately rather than recrawling a "not found".
 */
export function isLegacyGonePath(pathname: string): boolean {
  const lowerPath = normalizePath(pathname).toLowerCase();
  return (
    lowerPath === "/threats" ||
    lowerPath.startsWith("/threats/") ||
    lowerPath.startsWith("/intelligence/intel_") ||
    lowerPath === "/research" ||
    lowerPath.startsWith("/research/") ||
    lowerPath === "/intelligence/graph" ||
    lowerPath.startsWith("/intelligence/graph/") ||
    lowerPath === "/intelligence/relationships" ||
    lowerPath.startsWith("/intelligence/relationships/")
  );
}

export function legacyRedirectPath(pathname: string): string | null {
  const normalized = normalizePath(pathname);
  const direct = PATH_REDIRECTS[normalized] ?? PATH_REDIRECTS[normalized.toLowerCase()];
  if (direct) return direct;
  if (normalized === "/actors") return "/intelligence/threat-actors";
  if (normalized.startsWith("/actors/")) {
    return `/intelligence/threat-actors${normalized.slice("/actors".length)}`;
  }
  if (normalized.startsWith("/intelligence/actors/")) {
    return `/intelligence/threat-actors${normalized.slice("/intelligence/actors".length)}`;
  }
  if (normalized === "/vulnerabilities") return "/intelligence/vulnerabilities";
  if (normalized.startsWith("/vulnerabilities/")) {
    return `/intelligence/vulnerabilities${normalized.slice("/vulnerabilities".length)}`;
  }
  if (normalized.startsWith("/intelligence/malware/")) {
    const rest = normalized.slice("/intelligence/malware/".length);
    const firstSeg = rest.split("/")[0]?.toLowerCase() ?? "";
    if (firstSeg && firstSeg !== "advisories" && firstSeg !== "families") {
      // PHASE 17.05 — only a REAL report id belongs on the canonical report
      // route. A malware FAMILY slug (`medusa`) used to be redirected there and
      // died `301 → 404`; it now lands on the family hub.
      const isReportId = /^(mir_|rep_|report_|mal_)/.test(firstSeg) || /^mal-\d/.test(firstSeg);
      return isReportId
        ? `/malware/intelligence/reports/${rest}`
        : `/intelligence/malware/families/${rest}`;
    }
  }
  return null;
}
