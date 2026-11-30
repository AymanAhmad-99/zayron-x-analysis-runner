import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { cache } from "react";
import { VulnerabilityDetail } from "../../../components/VulnerabilityDetail";
import { getVulnerabilityDetail, type VulnerabilityDetail as Detail } from "../../../lib/api";
import { RelatedBriefings } from "../../../components/RelatedBriefings";
import { IntelAlertStrip } from "../../../components/IntelAlertStrip";
import { getRelatedNewsForEntity } from "../../../lib/news";
import { articleJsonLd, serializeJsonLd } from "../../../lib/jsonLd";
import { resolveVulnerabilityJsonLdDates } from "../../../lib/isoTimestamp";
import { getSiteUrl, getTurnstileSiteKey, isPreviewDeployment } from "../../../lib/siteConfig";
import { buildOpenGraph, resolvePageRobots, vulnerabilitySeoTitle } from "../../../lib/seo";

type Props = { params: Promise<{ id: string }> };

/**
 * Phase 5A — this page must reflect the stored intelligence on every request.
 *
 * A cached full-route render kept serving a pre-enrichment advisory and a v3
 * brief long after the row had been re-enriched and re-briefed. The API already
 * applies its own short `Cache-Control`, so rendering per request here costs one
 * in-worker read and removes an entire class of stale intelligence.
 */
export const revalidate = 300;

/**
 * Wave 4B audit — `generateMetadata` and the page body both need this record.
 * React's `cache` memoises the loader for the duration of ONE server request,
 * so a page render performs a single API call instead of two.
 */
const loadVulnerability = cache((id: string) => getVulnerabilityDetail(id));

const canonicalPath = (id: string) => `/intelligence/vulnerabilities/${encodeURIComponent(id)}`;

/** WITHHELD items are never indexable and never carry a JSON-LD node. */
function isWithheld(report: Detail | null | undefined): boolean {
  if (!report) return true;
  const status = (report.publication_status ?? report.status ?? "").toUpperCase();
  return status === "WITHHELD";
}

/** First real description available; never generated when the API had none. */
function realDescription(report: Detail): string | null {
  const summary = (report.summary ?? "").trim();
  if (summary) return summary;
  const executive = (report.structured_report?.assessment?.executive_assessment ?? "").trim();
  if (executive) return executive;
  const body = (report.body ?? "").trim();
  return body || null;
}

function clampDescription(value: string | null): string | undefined {
  if (!value) return undefined;
  const single = value.replace(/\s+/g, " ").trim();
  if (!single) return undefined;
  return single.length <= 160 ? single : `${single.slice(0, 157).trimEnd()}…`;
}

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { id } = await params;
  const result = await loadVulnerability(id);
  const report = result.data;

  if (!report) {
    return {
      title: "Vulnerability unavailable",
      robots: { index: false, follow: false },
    };
  }

  if (isWithheld(report)) {
    return {
      title: "Vulnerability unavailable",
      robots: resolvePageRobots({ preview: isPreviewDeployment(), indexable: false }),
      alternates: { canonical: canonicalPath(id.toUpperCase()) },
    };
  }

  const identifier = report.intelligence_id || id;
  const advisory = report.public_advisory;
  // Gate 3A.5 — entity-rich title (CVE · vendor/product · CVSS band) instead of
  // the generic "CVE-x Security Advisory" ingest title.
  const title = advisory
    ? vulnerabilitySeoTitle({
        cveId: advisory.cve_id || identifier,
        vendor: advisory.affected_vendor,
        product: advisory.affected_product,
        cvss: advisory.cvss_score,
      })
    : report.title
      ? `${identifier} — ${report.title}`
      : identifier;
  const description = clampDescription(advisory?.description ?? realDescription(report));
  // PHASE 16D — one canonical spelling: uppercase CVE identifiers only.
  const path = canonicalPath(id.toUpperCase());
  // Strict SEO tiering: a Tier-2 stub answers 200 but is never indexed. Google
  // crawl budget goes to dossiers that actually carry >= 2 enrichment signals.
  const indexable = report.index_tier === 1;
  const modifiedTime = report.modified_at ?? report.published_at ?? null;

  return {
    title,
    description,
    // Preview ALWAYS wins: verified CVE or not, a preview host is never indexable.
    robots: resolvePageRobots({ preview: isPreviewDeployment(), indexable }),
    alternates: { canonical: path },
    // PHASE 9A (F2) — one builder, so `images` can never be dropped.
    openGraph: buildOpenGraph({
      title,
      description: description ?? title,
      path,
      type: "article",
      image: `/api/og/cve/${encodeURIComponent(identifier)}`,
      publishedTime: report.published_at ?? null,
      modifiedTime,
    }),
    twitter: {
      card: "summary_large_image",
      title,
      description,
      images: [`/api/og/cve/${encodeURIComponent(identifier)}`],
    },
  };
}

export default async function VulnerabilityDetailPage({ params }: Props) {
  const { id } = await params;
  const result = await loadVulnerability(id);

  // PHASE 9A (F4) — a confirmed 404 is a 404. A transport failure throws so the
  // error boundary answers 503 and no false 404 is ever cached.
  if (result.state === "not_found") notFound();
  if (result.state === "error") throw new Error("Vulnerability advisory temporarily unavailable");
  if (result.state !== "success" || !result.data) notFound();

  const report = result.data;
  const identifier = report.intelligence_id ?? id;
  const path = canonicalPath(id.toUpperCase());
  const advisory = report.public_advisory;
  const headline = advisory
    ? vulnerabilitySeoTitle({
        cveId: advisory.cve_id || identifier,
        vendor: advisory.affected_vendor,
        product: advisory.affected_product,
        cvss: advisory.cvss_score,
      })
    : report.title ?? null;
  // PHASE 16D — GEO entity grounding. Software `about`, CWE `DefinedTerm`s and
  // ATT&CK technique links let answer engines resolve the advisory to real
  // entities instead of guessing from prose.
  const about = advisory && (advisory.affected_vendor || advisory.affected_product)
    ? {
        "@type": "SoftwareApplication",
        name: [advisory.affected_vendor, advisory.affected_product].filter(Boolean).join(" "),
        applicationCategory: "SecurityApplication",
        ...(advisory.affected_vendor
          ? { manufacturer: { "@type": "Organization", name: advisory.affected_vendor } }
          : {}),
      }
    : undefined;
  const cweMentions = (advisory?.cwe_ids ?? []).map((cwe) => ({
    "@type": "DefinedTerm",
    termCode: cwe,
    name: cwe,
    inDefinedTermSet: "https://cwe.mitre.org/",
  }));
  const attackMentions = (report.structured_report?.threat_context?.attack_mappings ?? [])
    .map((mapping) => String((mapping as { technique_id?: string })?.technique_id ?? "").trim())
    .filter(Boolean)
    .map((technique) => ({
      "@type": "DefinedTerm",
      termCode: technique,
      name: technique,
      inDefinedTermSet: "https://attack.mitre.org/",
    }));
  const mentions = [...cweMentions, ...attackMentions];
  // PHASE 0.1 — JSON-LD dates are resolved from source facts, not from a legacy
  // ingest-event datetime: the advisory's own publication date wins for
  // `datePublished`, and every value is strict ISO-8601 UTC.
  const jsonLdDates = resolveVulnerabilityJsonLdDates({
    reportPublishedAt: report.published_at,
    reportModifiedAt: report.modified_at,
    advisoryPublishedAt: advisory?.published_at,
    advisorySourceModifiedAt: advisory?.source_modified_at,
  });
  const jsonLd =
    report && !isWithheld(report)
      ? articleJsonLd({
          type: "TechArticle",
          url: `${getSiteUrl()}${path}`,
          siteUrl: getSiteUrl(),
          identifier,
          headline,
          description: clampDescription(realDescription(report)) ?? null,
          // Real SOURCE timestamps only. `updated_at` is a daily ingest touch and
          // is deliberately never used as the modified date.
          datePublished: jsonLdDates.datePublished,
          dateModified: jsonLdDates.dateModified,
          about,
          mentions,
          breadcrumbs: [
            { name: "Home", path: "/" },
            { name: "Intelligence", path: "/intelligence" },
            { name: "Vulnerabilities", path: "/intelligence/vulnerabilities" },
            { name: identifier, path },
          ],
        })
      : null;

  // PHASE 16C — the canonical detail payload already carries the bounded
  // reverse feed, so the page no longer pays a second sequential API round trip
  // on every SSR render. An ABSENT field (older API) still falls back to the
  // newsroom entity read; an empty array is a real "nothing cites this CVE".
  type RelatedNewsItem = Awaited<ReturnType<typeof getRelatedNewsForEntity>>[number];
  const embeddedNews = (report as { related_news?: RelatedNewsItem[] }).related_news;
  const relatedNews: RelatedNewsItem[] = Array.isArray(embeddedNews)
    ? embeddedNews
    : await getRelatedNewsForEntity("cve", String((report as any).cve_id || id).toUpperCase()).catch(() => []);

  return (
    <>
      {jsonLd ? (
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: serializeJsonLd(jsonLd) }}
        />
      ) : null}
      <VulnerabilityDetail id={id} initial={result} />
      <RelatedBriefings items={relatedNews} />
      <IntelAlertStrip turnstileSiteKey={getTurnstileSiteKey()} contained />
    </>
  );
}
