import type { NextConfig } from "next";
import { PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL } from "./app/lib/ssrCachePolicy";

/**
 * ZX-12 — baseline security headers for every web response.
 *
 * CSP choice: the app does NOT wire per-request nonces, and Next.js emits
 * inline bootstrap/hydration scripts. A rigid `script-src 'self'` would
 * white-screen the app, so inline scripts are explicitly permitted while every
 * other directive stays locked down.
 */
const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=()" },
  {
    key: "Content-Security-Policy",
    value:
      // PHASE 7.2 — Cloudflare Turnstile (self-serve key form) loads its script
      // from challenges.cloudflare.com, frames the challenge in an iframe and
      // calls back to that origin. Without these three directives the widget is
      // blocked by CSP and the form submits with no token.
      // PHASE 9C — Cloudflare Web Analytics injects `static.cloudflareinsights.com`
      // and beacons to `cloudflareinsights.com`. Without both the beacon is blocked
      // and every page logs a CSP violation. Kept in lockstep with
      // `middleware.ts`, which applies the same policy on every path.
      "default-src 'self'; script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' https://challenges.cloudflare.com https://cloudflareinsights.com https://zayron-x.co https://www.zayron-x.co; frame-src 'self' https://challenges.cloudflare.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  },
];

const nextConfig: NextConfig = {
  reactStrictMode: true,
  async headers() {
    return [
      { source: "/:path*", headers: securityHeaders },
      {
        source: "/",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/intelligence",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/intelligence/malware",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/about",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/security",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/methodology",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/privacy",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/cookies",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/legal",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/signal-index",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/malware-handling",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/pricing",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/developers",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/news",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        // PHASE 7.3 — an already-published advisory is immutable, so the dossier
        // is cacheable for 5 minutes with a stale fallback instead of being
        // re-rendered on every crawl hit.
        source: "/intelligence/malware/advisories/:id*",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        // PHASE 8B — the Exploit & Weaponization Radar is a live read over the
        // same 300s API cache, so the HTML shares that window.
        source: "/intelligence/exploits",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      // PHASE 8C — the connected threat graph (index + every dossier) and the
      // campaign index share the API's 300s window. The bare path is declared
      // separately: `:path*` only matches when a segment is present in this
      // build, and the index HTML must be cacheable too.
      {
        source: "/intelligence/threat-actors",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/intelligence/threat-actors/:path*",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/intelligence/campaigns",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      {
        source: "/intelligence/campaigns/:path*",
        headers: [
          { key: "Cache-Control", value: "public, s-maxage=300, stale-while-revalidate=600" },
        ],
      },
      // PHASE 16C — the public vulnerability index and every advisory used to
      // reach the browser with `no-store`. An anonymous 200 now carries the same
      // 300s window the API uses, with a 1h stale fallback, so a crawler hit is
      // answered from the edge instead of re-rendering and re-reading D1.
      {
        source: "/intelligence/vulnerabilities",
        headers: [
          { key: "Cache-Control", value: PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL },
        ],
      },
      {
        source: "/intelligence/vulnerabilities/:path*",
        headers: [
          { key: "Cache-Control", value: PUBLIC_VULNERABILITY_HTML_CACHE_CONTROL },
        ],
      },
    ];
  },
};

export default nextConfig;
