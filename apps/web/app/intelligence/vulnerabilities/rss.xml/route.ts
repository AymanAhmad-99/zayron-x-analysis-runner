import { getVulnerabilities } from "../../../lib/api";
import { buildVulnerabilityRss, isFeedEligible, RSS_CACHE_CONTROL } from "../../../lib/cveRss";

/**
 * PHASE 16D — CVE / KEV RSS 2.0 feed.
 *
 * The latest 30 STRICT Tier-1 dossiers that are either CISA KEV or Critical/High
 * impact. Severity is the CVSS band only; exploitation is a separate
 * `P0 · CISA KEV` fact. No `UNKNOWN` string is ever emitted.
 */

export const revalidate = 300;

export async function GET(): Promise<Response> {
  const result = await getVulnerabilities({ limit: 60, indexTier: 1 });
  if (result.state === "error") {
    return new Response("Vulnerability feed temporarily unavailable", {
      status: 503,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
    });
  }
  const rows = (result.data?.items ?? []).filter(isFeedEligible);
  return new Response(buildVulnerabilityRss(rows), {
    status: 200,
    headers: {
      "Content-Type": "application/rss+xml; charset=utf-8",
      "Cache-Control": RSS_CACHE_CONTROL,
    },
  });
}
