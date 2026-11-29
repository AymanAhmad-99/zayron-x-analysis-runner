/**
 * PHASE 16D — pure RSS 2.0 builder for the CVE / KEV feed.
 *
 * Kept free of Next.js and fetch so the exact XML the route serves is unit
 * testable. Severity is the CVSS band only; exploitation is a separate P0 fact.
 */

export const RSS_SITE = "https://zayron-x.co";
export const RSS_FEED_PATH = "/intelligence/vulnerabilities/rss.xml";
export const RSS_CACHE_CONTROL = "public, s-maxage=300, stale-while-revalidate=1800";

/** The subset of a vulnerability row the feed consumes. */
export interface RssVulnerabilityRow {
  id?: string;
  intelligence_id?: string;
  title?: string;
  summary?: string;
  severity?: string;
  severity_band?: string;
  priority?: string;
  kev?: boolean;
  affected_vendor?: string;
  affected_product?: string;
  modified_at?: string;
  published_at?: string;
  kev_date_added?: string;
}

export function escapeXml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/** CVSS band only. KEV / EPSS never raise it. Never `UNKNOWN`. */
export function honestSeverity(row: RssVulnerabilityRow): string {
  const explicit = String(row.severity_band ?? "").trim().toUpperCase();
  if (["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"].includes(explicit)) return explicit;
  const raw = String(row.severity ?? "").trim().toUpperCase();
  if (["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"].includes(raw)) return raw;
  return "Pending CVSS";
}

function realDate(row: RssVulnerabilityRow): string {
  return String(row.modified_at || row.published_at || row.kev_date_added || "").trim();
}

export function feedItemDate(row: RssVulnerabilityRow): string | null {
  const parsed = Date.parse(realDate(row));
  return Number.isFinite(parsed) ? new Date(parsed).toUTCString() : null;
}

export function feedIsoDate(row: RssVulnerabilityRow): string | null {
  const parsed = Date.parse(realDate(row));
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
}

export function isFeedEligible(row: RssVulnerabilityRow): boolean {
  const severity = honestSeverity(row).toUpperCase();
  const kev = row.kev === true || String(row.priority ?? "").toUpperCase() === "P0";
  return kev || severity === "CRITICAL" || severity === "HIGH";
}

export function buildVulnerabilityRss(rows: RssVulnerabilityRow[]): string {
  const items = rows.slice(0, 30).map((row) => {
    const cve = String(row.intelligence_id || row.id || "").trim().toUpperCase();
    const severity = honestSeverity(row);
    const kev = row.kev === true || String(row.priority ?? "").toUpperCase() === "P0";
    const priority = kev ? "P0 · CISA KEV" : "P1–P3";
    const link = `${RSS_SITE}/intelligence/vulnerabilities/${encodeURIComponent(cve)}`;
    const pubDate = feedItemDate(row);
    const iso = feedIsoDate(row);
    const description = [
      `${cve} — ${severity} impact · ${priority}${kev ? " (exploitation confirmed)" : ""}.`,
      row.affected_vendor || row.affected_product
        ? `Affected: ${[row.affected_vendor, row.affected_product].filter(Boolean).join(" ")}.`
        : null,
      row.summary ? String(row.summary).replace(/\s+/g, " ").trim().slice(0, 400) : null,
    ]
      .filter(Boolean)
      .join(" ");
    return [
      "<item>",
      `<title>${escapeXml(`${cve} · ${severity}${kev ? " · P0 · CISA KEV" : ""}`)}</title>`,
      `<link>${escapeXml(link)}</link>`,
      `<guid isPermaLink="true">${escapeXml(link)}</guid>`,
      pubDate ? `<pubDate>${pubDate}</pubDate>` : "",
      iso ? `<atom:updated>${iso}</atom:updated>` : "",
      `<description>${escapeXml(description)}</description>`,
      `<category>${escapeXml(severity)}</category>`,
      kev ? "<category>CISA KEV</category>" : "",
      "</item>",
    ]
      .filter(Boolean)
      .join("");
  });

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
    "<channel>",
    "<title>ZAYRON-X — Verified CVE &amp; CISA KEV Advisories</title>",
    `<link>${RSS_SITE}/intelligence/vulnerabilities</link>`,
    "<description>Strictly verified, enriched CVE advisories: CVSS impact, CISA KEV exploitation, EPSS and CWE, with honest attribution.</description>",
    "<language>en</language>",
    `<atom:link href="${RSS_SITE}${RSS_FEED_PATH}" rel="self" type="application/rss+xml" />`,
    '<atom:link href="https://pubsubhubbub.appspot.com/" rel="hub" />',
    `<lastBuildDate>${new Date().toUTCString()}</lastBuildDate>`,
    ...items,
    "</channel>",
    "</rss>",
  ].join("");
}
