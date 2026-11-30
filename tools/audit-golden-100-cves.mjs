#!/usr/bin/env bun
/**
 * PHASE 16D — 100-CVE Golden Quality Benchmark (read-only CLI).
 *
 *   bun run audit:golden-100 -- --fixture
 *   bun run audit:golden-100 -- --api-base https://zayron-x.co/api/v1
 *
 * Five hard gates per CVE (20 points each, 100 total):
 *   1. Zero date spoofing          — JSON-LD dates come from real source dates.
 *   2. Zero severity conflation    — CVSS band only; KEV is a separate P0 fact.
 *   3. Taxonomy & parser hygiene   — no salsa.debian.org leak, no CWE-90/91 SQL.
 *   4. Honest attribution          — no blanket source string, no 0.85/0.94.
 *   5. SEO/GEO tiering             — Tier-1 has >=2 signals + lastmod; Tier-2 is
 *                                    noindex,follow and absent from sitemaps.
 *
 * Exit code 1 when `score < --min-score` (default 98). The fixture mode is fully
 * deterministic and touches no network.
 */

import { pathToFileURL } from "node:url";

const ISO_8601 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
const BLANKET_SOURCE_TOKENS = [
  "nvd",
  "cve.org",
  "cveorg",
  "cisa-kev",
  "kev",
  "epss",
  "osv",
  "ghsa",
  "cisa",
];
const FORBIDDEN_CONFIDENCE = new Set([0.85, 0.94]);
const DEBIAN_SALSA = /salsa\.debian\.org/i;

/**
 * PHASE 16D.3 — the generic catalog URL is NOT a second authority reference.
 * Shared verbatim with 0047 and `indexTierSql.ts`: a KEV stub whose only
 * reference is this URL is a 1-signal row and stays Tier 2.
 */
export const GENERIC_KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";

function isSubstantiveReference(ref) {
  const url = String(ref?.url ?? ref ?? "").trim();
  if (!/^https?:\/\//i.test(url)) return false;
  return !url.toLowerCase().startsWith(GENERIC_KEV_CATALOG_URL);
}

/** A real advisory/vendor/NVD/patch URL, never the generic KEV catalog page. */
export function hasSubstantiveReference(record) {
  if (isSubstantiveReference(record?.patch_url)) return true;
  return asArray(record?.references).some(isSubstantiveReference);
}

/** Canonical `CWE-\d+` strings from either shape (`["CWE-79"]` or `[{ id }]`). */
export function normalizeCweIds(value) {
  const entries = asArray(value);
  const ids = [];
  for (const entry of entries) {
    const raw = typeof entry === "string" ? entry : entry && typeof entry === "object" ? entry.id : null;
    if (typeof raw !== "string") continue;
    const token = raw.trim().toUpperCase();
    if (/^CWE-\d+$/.test(token) && !ids.includes(token)) ids.push(token);
  }
  return ids;
}

export const SEVERITY_BANDS = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

export function severityFromCvss(score) {
  if (score === null || score === undefined || Number.isNaN(Number(score))) return "PENDING_CVSS";
  const value = Number(score);
  if (value === 0) return "NONE";
  if (value < 4) return "LOW";
  if (value < 7) return "MEDIUM";
  if (value < 9) return "HIGH";
  return "CRITICAL";
}

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function text(value) {
  return typeof value === "string" ? value.trim() : "";
}

function realDate(record) {
  return text(record.modified_at) || text(record.published_at) || text(record.kev_date_added) || null;
}

/** The same >=2-signal rule the database tier assignment must follow. */
export function enrichmentSignals(record) {
  const signals = [];
  if (record.cvss_score !== null && record.cvss_score !== undefined) signals.push("cvss");
  if (asArray(record.cwe_ids).length > 0) signals.push("cwe");
  if (asArray(record.affected_versions).length > 0 || asArray(record.fixed_versions).length > 0) signals.push("versions");
  if (record.strategic_brief) signals.push("brief");
  if (Number(record.has_poc) === 1) signals.push("poc");
  if (Number(record.has_detection_rule) === 1) signals.push("rule");
  if (Number(record.has_news_link) === 1) signals.push("news");
  if (Number(record.epss_score) >= 0.7) signals.push("epss");
  if (Number(record.is_exploited_in_wild) === 1 && hasSubstantiveReference(record)) {
    signals.push("kev_refs");
  }
  return signals;
}

export function expectedTier(record) {
  const complete =
    text(record.provenance_state) === "AUTHORITATIVE_VERIFIED" &&
    text(record.description).length > 0 &&
    text(record.affected_vendor).length > 0;
  return complete && enrichmentSignals(record).length >= 2 ? 1 : 2;
}

export function expectedPriority(record) {
  if (Number(record.is_exploited_in_wild) === 1) return "P0";
  const band = severityFromCvss(record.cvss_score);
  if (band === "CRITICAL") return "P1";
  if (band === "HIGH") return "P2";
  return "P3";
}

/**
 * Score one record across the five gates.
 * Returns { gates: { date, severity, taxonomy, attribution, seo }, failures }.
 */
export function evaluateRecord(record) {
  const failures = [];
  const gates = { date: true, severity: true, taxonomy: true, attribution: true, seo: true };

  // 1 — date spoofing
  const jsonld = record.jsonld || {};
  const expectedModified = realDate(record);
  const dateModified = text(jsonld.dateModified);
  const datePublished = text(jsonld.datePublished);
  if (!dateModified || !ISO_8601.test(dateModified)) {
    gates.date = false;
    failures.push("DATE_NOT_ISO");
  } else if (expectedModified && dateModified !== expectedModified) {
    gates.date = false;
    failures.push("DATE_MODIFIED_SPOOFED");
  }
  if (datePublished && !ISO_8601.test(datePublished)) {
    gates.date = false;
    failures.push("DATE_PUBLISHED_NOT_ISO");
  }
  if (!datePublished && text(record.published_at)) {
    gates.date = false;
    failures.push("DATE_PUBLISHED_MISSING");
  }
  const updatedTouch = text(record.updated_at);
  if (updatedTouch && dateModified === updatedTouch && expectedModified && updatedTouch !== expectedModified) {
    gates.date = false;
    failures.push("DATE_USES_INGEST_TOUCH");
  }

  // 2 — severity conflation
  const expectedSeverity = severityFromCvss(record.cvss_score);
  const reportedSeverity = text(record.severity).toUpperCase();
  if (reportedSeverity !== expectedSeverity) {
    gates.severity = false;
    failures.push(`SEVERITY_CONFLATED:${reportedSeverity || "EMPTY"}!=${expectedSeverity}`);
  }
  if (/KEV|EXPLOIT/i.test(reportedSeverity)) {
    gates.severity = false;
    failures.push("SEVERITY_CONTAINS_EXPLOITATION");
  }
  const priority = text(record.operational_priority).toUpperCase();
  if (priority !== expectedPriority(record)) {
    gates.severity = false;
    failures.push(`PRIORITY_WRONG:${priority || "EMPTY"}!=${expectedPriority(record)}`);
  }

  // 3 — taxonomy & parser hygiene
  const vendor = text(record.affected_vendor).toLowerCase();
  for (const ref of asArray(record.references)) {
    const url = String(ref?.url || ref || "");
    if (DEBIAN_SALSA.test(url) && !vendor.includes("debian")) {
      gates.taxonomy = false;
      failures.push("SALSA_DEBIAN_LINK_LEAK");
      break;
    }
  }
  const cwes = asArray(record.cwe_ids).map((cwe) => String(cwe).toUpperCase());
  if (cwes.some((cwe) => !/^CWE-\d+$/.test(cwe))) {
    gates.taxonomy = false;
    failures.push("CWE_MALFORMED");
  }
  for (const cwe of cwes) {
    const label = text(record.cwe_labels?.[cwe]);
    if ((cwe === "CWE-90" || cwe === "CWE-91") && /sql\s*injection/i.test(label)) {
      gates.taxonomy = false;
      failures.push(`CWE_MISLABELLED:${cwe}`);
    }
  }
  if (/sql\s*injection/i.test(text(record.category)) && cwes.some((c) => c === "CWE-90" || c === "CWE-91")) {
    gates.taxonomy = false;
    failures.push("CATEGORY_MISLABELLED");
  }

  // 4 — honest attribution
  const sources = asArray(record.contributing_sources).map((source) => String(source).toLowerCase());
  // A blanket string is one entry that lists many publishers ("NVD / CISA KEV /
  // EPSS / OSV"), not a genuine short attribution list that happens to contain
  // real source names.
  const blanketEntry = sources.some(
    (source) => source.split(/[\/,|+]/).map((part) => part.trim()).filter(Boolean).length >= 4,
  );
  if (sources.length > 6 || new Set(sources).size !== sources.length || blanketEntry) {
    gates.attribution = false;
    failures.push("BLANKET_ATTRIBUTION");
  }
  const confidence = record.confidence;
  if (typeof confidence === "number" && FORBIDDEN_CONFIDENCE.has(confidence)) {
    gates.attribution = false;
    failures.push("HARDCODED_CONFIDENCE");
  }

  // 5 — SEO/GEO tiering
  const tier = Number(record.index_tier);
  const expected = expectedTier(record);
  if (tier !== expected) {
    gates.seo = false;
    failures.push(`TIER_WRONG:${tier}!=${expected}`);
  }
  const canonical = text(record.canonical_url);
  if (!/\/intelligence\/vulnerabilities\/CVE-\d{4}-\d{4,19}$/.test(canonical)) {
    gates.seo = false;
    failures.push("CANONICAL_NOT_UPPERCASE");
  }
  const robots = text(record.robots).toLowerCase();
  if (tier === 1) {
    if (enrichmentSignals(record).length < 2) {
      gates.seo = false;
      failures.push("TIER1_TOO_FEW_SIGNALS");
    }
    if (!ISO_8601.test(text(record.sitemap_lastmod))) {
      gates.seo = false;
      failures.push("TIER1_MISSING_LASTMOD");
    }
    if (record.sitemap_eligible !== true) {
      gates.seo = false;
      failures.push("TIER1_NOT_IN_SITEMAP");
    }
  } else {
    if (!robots.includes("noindex") || !robots.includes("follow")) {
      gates.seo = false;
      failures.push("TIER2_NOT_NOINDEX_FOLLOW");
    }
    if (record.sitemap_eligible === true) {
      gates.seo = false;
      failures.push("TIER2_IN_SITEMAP");
    }
  }

  return { gates, failures };
}

export function scoreRecords(records) {
  const results = [];
  let passed = 0;
  let hardFailed = 0;
  for (const record of records) {
    const { gates, failures } = evaluateRecord(record);
    const gatePasses = Object.values(gates).filter(Boolean).length;
    passed += gatePasses;
    if (!gates.date || !gates.severity) {
      hardFailed += 1;
    }
    results.push({ cve_id: record.cve_id, gates, failures });
  }
  const maxPoints = records.length * 5;
  const score = maxPoints === 0 ? 0 : Math.round((passed / maxPoints) * 10000) / 100;
  return {
    score,
    results,
    total: records.length,
    failed: results.filter((r) => r.failures.length > 0).length,
    hard_failed: hardFailed,
  };
}

// ── deterministic fixture ────────────────────────────────────────────────

const VENDORS = ["Microsoft", "Cisco", "Oracle", "Ivanti", "Fortinet", "Atlassian", "VMware", "Apache"];
const PRODUCTS = ["Windows", "IOS XE", "WebLogic", "Connect Secure", "FortiOS", "Confluence", "vCenter", "HTTP Server"];

function fixtureRecord(index) {
  const seq = 1001 + index;
  const cve = `CVE-2026-${seq}`;
  const tier2 = index % 5 === 4; // 20 of 100 are honest stubs
  const kev = index % 3 === 0;
  const cvss = tier2 ? null : [9.8, 8.2, 7.5, 5.3, 4.1][index % 5];
  const published = `2026-0${(index % 9) + 1}-1${index % 9}T0${index % 9}:00:00Z`;
  const modified = index % 4 === 0 ? null : `2026-1${index % 2}-0${(index % 9) + 1}T1${index % 9}:30:00Z`;
  const cwes = tier2 ? [] : index % 2 === 0 ? ["CWE-79"] : ["CWE-89"];
  const references = tier2
    ? []
    : kev
      ? [{ url: `https://nvd.nist.gov/vuln/detail/${cve}` }, { url: `https://${VENDORS[index % VENDORS.length].toLowerCase()}.com/advisory/${cve}` }]
      : [{ url: `https://nvd.nist.gov/vuln/detail/${cve}` }];
  const record = {
    cve_id: cve,
    title: `${cve} ${PRODUCTS[index % PRODUCTS.length]} advisory`,
    description: tier2 ? "" : `A verified vulnerability in ${PRODUCTS[index % PRODUCTS.length]} affecting deployed instances.`,
    affected_vendor: tier2 ? "" : VENDORS[index % VENDORS.length],
    affected_product: PRODUCTS[index % PRODUCTS.length],
    provenance_state: "AUTHORITATIVE_VERIFIED",
    cvss_score: cvss,
    severity: severityFromCvss(cvss),
    operational_priority: kev ? "P0" : undefined,
    cwe_ids: cwes,
    cwe_labels: Object.fromEntries(cwes.map((cwe) => [cwe, cwe === "CWE-79" ? "Cross-site Scripting" : "SQL Injection"])),
    category: cwes.includes("CWE-79") ? "Web Application" : "Injection",
    affected_versions: tier2 ? [] : [`< ${5 + (index % 4)}.0`],
    fixed_versions: tier2 ? [] : [`${5 + (index % 4)}.1`],
    references,
    is_exploited_in_wild: kev ? 1 : 0,
    kev_date_added: kev ? `2026-10-0${(index % 9) + 1}` : null,
    guardrail: "No exploitation fact may raise the impact band.",
    published_at: published,
    modified_at: modified,
    updated_at: `2026-11-2${index % 9}T23:59:00Z`,
    strategic_brief: !tier2 && index % 3 === 1,
    has_poc: !tier2 && index % 7 === 0 ? 1 : 0,
    has_detection_rule: !tier2 && index % 11 === 0 ? 1 : 0,
    has_news_link: !tier2 && index % 13 === 0 ? 1 : 0,
    index_tier: tier2 ? 2 : 1,
    contributing_sources: tier2
      ? ["cisa-kev"]
      : kev
        ? ["nvd", "cisa-kev", "first-epss"]
        : ["nvd"],
    confidence: 0.72,
    jsonld: {
      datePublished: published,
      dateModified: modified || published,
    },
    robots: tier2 ? "noindex, follow" : "index, follow",
    canonical_url: `https://zayron-x.co/intelligence/vulnerabilities/${cve}`,
    sitemap_eligible: !tier2,
    sitemap_lastmod: modified || published,
  };
  // Priority for non-KEV rows is derived, but only when the record states one.
  if (!kev) delete record.operational_priority;
  record.operational_priority = expectedPriority(record);
  return record;
}

export function buildFixture() {
  return Array.from({ length: 100 }, (_, index) => fixtureRecord(index));
}

// ── live mode ───────────────────────────────────────────────────────────

function parseJsonArrayField(arrayVal, jsonVal) {
  if (Array.isArray(arrayVal)) return arrayVal;
  if (typeof jsonVal === "string" && jsonVal.trim()) {
    try {
      const parsed = JSON.parse(jsonVal);
      if (Array.isArray(parsed)) return parsed;
    } catch {
      return [];
    }
  }
  return [];
}

/** Extract robots, canonical, and TechArticle JSON-LD dates from live SSR HTML. */
export function parseSsrHtmlSignals(html) {
  const body = String(html ?? "");
  const robotsMatch =
    /<meta\b[^>]*\bname\s*=\s*["']robots["'][^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*>/i.exec(body) ||
    /<meta\b[^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*\bname\s*=\s*["']robots["'][^>]*>/i.exec(body);
  const canonicalMatch =
    /<link\b[^>]*\brel\s*=\s*["']canonical["'][^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>/i.exec(body) ||
    /<link\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*\brel\s*=\s*["']canonical["'][^>]*>/i.exec(body);

  let datePublished = "";
  let dateModified = "";
  const ldRegex = /<script\b[^>]*\btype\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  for (const match of body.matchAll(ldRegex)) {
    try {
      const parsed = JSON.parse(match[1]);
      const items = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed?.["@graph"])
          ? parsed["@graph"]
          : [parsed];
      for (const item of items) {
        if (!item || typeof item !== "object") continue;
        const types = Array.isArray(item["@type"]) ? item["@type"] : [item["@type"]];
        if (types.includes("TechArticle") || types.includes("Article")) {
          if (!datePublished && typeof item.datePublished === "string") datePublished = item.datePublished;
          if (!dateModified && typeof item.dateModified === "string") dateModified = item.dateModified;
        }
      }
    } catch {
      // Ignore unrelated malformed JSON-LD blocks during inspection.
    }
  }

  return {
    robots: robotsMatch ? robotsMatch[1].trim() : "",
    canonical_url: canonicalMatch ? canonicalMatch[1].trim() : "",
    jsonld: {
      datePublished,
      dateModified,
    },
  };
}

export function extractSitemapCves(xml) {
  const set = new Set();
  for (const match of String(xml ?? "").matchAll(/\/intelligence\/vulnerabilities\/(CVE-\d{4}-\d{4,19})\b/gi)) {
    set.add(match[1].toUpperCase());
  }
  return set;
}

export function mapApiRecord(row, extras = {}) {
  const cve = text(row.cve_id).toUpperCase();
  // PHASE 16D.3 — public CWE contract: canonical `CWE-\d+` strings only.
  const cweIds = normalizeCweIds(parseJsonArrayField(row.cwe_ids, row.cwe_ids_json));
  const affectedVersions = parseJsonArrayField(row.affected_versions, row.affected_versions_json);
  const fixedVersions = parseJsonArrayField(row.fixed_versions, row.fixed_versions_json);
  const references = parseJsonArrayField(row.references, row.references_json);
  const contributingSources = parseJsonArrayField(row.contributing_sources, row.contributing_sources_json);
  const hasBrief = Boolean(
    row.strategic_brief ||
      text(row.strategic_brief_version) ||
      text(row.strategic_brief_json),
  );
  const tier = Number(row.index_tier);
  const ssr = extras.ssrSignals || null;
  const sitemapSet = extras.sitemapSet || null;

  return {
    cve_id: cve,
    title: row.title,
    description: row.description,
    affected_vendor: row.affected_vendor,
    affected_product: row.affected_product,
    provenance_state: row.provenance_state,
    cvss_score: row.cvss_score,
    severity: row.severity,
    operational_priority:
      text(row.priority) ||
      text(row.operational_priority) ||
      (Number(row.is_exploited_in_wild) === 1 ? "P0" : undefined),
    cwe_ids: cweIds,
    affected_versions: affectedVersions,
    fixed_versions: fixedVersions,
    references,
    patch_url: row.patch_url ?? null,
    epss_score: row.epss_score ?? null,
    is_exploited_in_wild: row.is_exploited_in_wild,
    kev_date_added: row.kev_date_added ?? null,
    published_at: row.published_at,
    modified_at: row.modified_at,
    updated_at: row.updated_at,
    strategic_brief: hasBrief,
    has_poc: row.has_poc,
    has_detection_rule: row.has_detection_rule,
    has_news_link: row.has_news_link,
    index_tier: tier,
    contributing_sources: contributingSources,
    confidence:
      typeof row.completeness_confidence === "number"
        ? row.completeness_confidence
        : row.confidence,
    jsonld: {
      datePublished: ssr?.jsonld?.datePublished || row.published_at,
      dateModified: ssr?.jsonld?.dateModified || text(row.modified_at) || text(row.published_at),
    },
    robots: ssr?.robots || (tier === 1 ? "index, follow" : "noindex, follow"),
    canonical_url: ssr?.canonical_url || `https://zayron-x.co/intelligence/vulnerabilities/${cve}`,
    sitemap_eligible: sitemapSet ? sitemapSet.has(cve) : tier === 1,
    sitemap_lastmod: text(row.modified_at) || text(row.published_at),
  };
}

async function mapConcurrent(items, limit, fn) {
  const results = new Array(items.length);
  let cursor = 0;
  async function worker() {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await fn(items[idx], idx);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, Math.max(1, items.length)) }, () => worker()));
  return results;
}

export async function loadLive(apiBase, options = {}) {
  const fetchImpl = options.fetchFn ?? fetch;
  const base = apiBase.replace(/\/+$/, "");
  const listRes = await fetchImpl(`${base}/vulnerabilities?limit=100`, {
    headers: { accept: "application/json" },
  });
  if (!listRes.ok) throw new Error(`API returned HTTP ${listRes.status}`);
  const payload = await listRes.json();
  const listRows = (Array.isArray(payload?.data) ? payload.data : []).slice(0, 100);

  let sitemapSet = null;
  const webBase = text(options.webBase).replace(/\/+$/, "");
  if (webBase) {
    const smRes = await fetchImpl(`${webBase}/sitemaps/vulnerabilities-1.xml`, {
      headers: { accept: "application/xml, text/xml" },
    }).catch(() => null);
    if (smRes && smRes.ok) {
      sitemapSet = extractSitemapCves(await smRes.text());
    }
  }

  return mapConcurrent(listRows, 8, async (row) => {
    const cve = text(row.cve_id || row.id).toUpperCase();
    let merged = row;
    if (cve) {
      const detailRes = await fetchImpl(`${base}/vulnerabilities/${encodeURIComponent(cve)}`, {
        headers: { accept: "application/json" },
      }).catch(() => null);
      if (detailRes && detailRes.ok) {
        const detailPayload = await detailRes.json().catch(() => null);
        if (detailPayload?.data && typeof detailPayload.data === "object") {
          merged = { ...row, ...detailPayload.data };
        }
      }
    }

    let ssrSignals = null;
    if (webBase && cve) {
      const htmlRes = await fetchImpl(`${webBase}/intelligence/vulnerabilities/${encodeURIComponent(cve)}`, {
        headers: { accept: "text/html" },
      }).catch(() => null);
      if (htmlRes && htmlRes.ok) {
        ssrSignals = parseSsrHtmlSignals(await htmlRes.text());
      }
    }

    return mapApiRecord(merged, { ssrSignals, sitemapSet });
  });
}

// ── reporting ───────────────────────────────────────────────────────────

export function renderMarkdown(report) {
  const lines = [
    "# ZAYRON-X — 100-CVE Golden Quality Benchmark",
    "",
    `Generated: ${report.generated_at}`,
    `Mode: ${report.mode}`,
    `Score: **${report.score} / 100** (threshold ${report.min_score})`,
    `Records: ${report.total} · failing: ${report.failed} · hard invariant failures (date/severity): ${report.hard_failed ?? 0}`,
    `Verdict: **${report.ok ? "PASS" : "FAIL"}**`,
    "",
    "## Gate results",
    "",
    "| CVE | Date | Severity | Taxonomy | Attribution | SEO | Failures |",
    "| --- | --- | --- | --- | --- | --- | --- |",
  ];
  for (const result of report.results) {
    lines.push(
      `| ${result.cve_id} | ${mark(result.gates.date)} | ${mark(result.gates.severity)} | ${mark(result.gates.taxonomy)} | ${mark(result.gates.attribution)} | ${mark(result.gates.seo)} | ${result.failures.join(", ") || "—"} |`,
    );
  }
  return `${lines.join("\n")}\n`;
}

function mark(value) {
  return value ? "PASS" : "FAIL";
}

function parseArgs(argv) {
  const args = [...argv];
  const options = { fixture: false, apiBase: "", webBase: "", minScore: 98, json: false, injectDefect: "" };
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "--fixture") options.fixture = true;
    else if (arg === "--json") options.json = true;
    else if (arg === "--api-base") options.apiBase = args[++i] || "";
    else if (arg.startsWith("--api-base=")) options.apiBase = arg.split("=").slice(1).join("=");
    else if (arg === "--web-base") options.webBase = args[++i] || "";
    else if (arg.startsWith("--web-base=")) options.webBase = arg.split("=").slice(1).join("=");
    else if (arg === "--min-score") options.minScore = Number(args[++i]) || 98;
    else if (arg.startsWith("--min-score=")) options.minScore = Number(arg.split("=")[1]) || 98;
    else if (arg === "--inject-defect") options.injectDefect = String(args[++i] || "").toLowerCase();
    else if (arg.startsWith("--inject-defect=")) options.injectDefect = arg.split("=").slice(1).join("=").toLowerCase();
  }
  return options;
}

/**
 * Fault injection used ONLY by the unit gate: proves the benchmark actually
 * fails when the pipeline lies. Never reachable from a live audit.
 */
export function applyDefect(records, defect) {
  if (!Array.isArray(records) || records.length === 0) return records;
  if (defect === "date") {
    records[0] = { ...records[0], jsonld: { ...records[0].jsonld, dateModified: "2026-12-25T00:00:00Z" } };
  } else if (defect === "severity") {
    records[0] = {
      ...records[0],
      cvss_score: 5.3,
      severity: "CRITICAL",
      operational_priority: "P0",
    };
  }
  return records;
}

export async function runAudit(options = {}) {
  const mode = options.apiBase ? "live" : "fixture";
  const records = options.apiBase ? await loadLive(options.apiBase, options) : buildFixture();
  if (!options.apiBase && options.injectDefect) applyDefect(records, options.injectDefect);
  const scored = scoreRecords(records);
  const minScore = Number(options.minScore ?? 98);
  const ok = scored.score >= minScore && scored.hard_failed === 0;
  const report = {
    generated_at: new Date().toISOString(),
    mode,
    min_score: minScore,
    ok,
    ...scored,
  };
  return report;
}

const isMain =
  typeof import.meta.main === "boolean"
    ? import.meta.main
    : Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const options = parseArgs(process.argv.slice(2));
  if (!options.fixture && !options.apiBase) {
    console.error("usage: audit-golden-100 --fixture | --api-base https://host/api/v1 [--web-base https://host] [--min-score 98] [--json]");
    process.exit(2);
  }
  runAudit(options)
    .then((report) => {
      const output = options.json ? JSON.stringify(report, null, 2) : renderMarkdown(report);
      process.stdout.write(`${output}\n`);
      process.exit(report.ok ? 0 : 1);
    })
    .catch((error) => {
      console.error(`[audit:golden-100] FAILED: ${error?.message || error}`);
      process.exit(1);
    });
}
