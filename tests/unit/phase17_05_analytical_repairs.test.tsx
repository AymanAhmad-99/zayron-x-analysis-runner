/**
 * PHASE 17.05 — regression coverage for the analytical-brain repairs.
 *
 * Each test targets the exact defect proven by the Phase 17.0 read-only audit:
 *   1. Nuclei templates truncated alphabetically → 2026 catalog CVEs unmatched.
 *   2. GitHub PoC mirror farms inflating `has_poc`.
 *   3. Strategic analyst running inside the feed-fetch invocation (budget death).
 *   4. Malware family pivot `301 → 404`.
 *   5. Radar `"PENDING — token not yet on ingest"` while pulses exist.
 *   6. Raw `UNKNOWN` severity on page 1.
 *   7. Mid-word news slug/title truncation.
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import {
  parseNucleiCveTemplates,
} from "../../workers/ingest/src/detectionRules";
import {
  isSpamPocRepository,
  parsePocIndex,
} from "../../workers/ingest/src/pocSync";
import {
  cleanNewsTitle,
  slugify,
} from "../../workers/ingest/src/newsIngest";
import {
  isStrategicAnalystSlot,
  STRATEGIC_ISOLATED_BATCH,
} from "../../workers/ingest/src/strategicCveAnalysis";
import { isProviderQuotaError } from "../../packages/intelligence/src/vulnerability/strategicRunner";
import { legacyRedirectPath } from "../../apps/web/app/lib/legacyRoutes";
import { buildIocTelemetry } from "../../apps/web/app/components/IocWorkbench";
import { displaySeverity } from "../../apps/web/app/components/VulnerabilityList";
import type { IocStats } from "../../apps/web/app/lib/api";

const read = (path: string) => readFileSync(path, "utf8");

function treeEntry(year: number, id: string) {
  return { path: `http/cves/${year}/CVE-${year}-${id}.yaml`, type: "blob" };
}

describe("PHASE 17.05 — Nuclei selection is catalog-relevant, not alphabetical", () => {
  test("KEV + catalog 2026 CVE outranks the 2021/2022 alphabetical overflow", () => {
    const entries = [
      // What the old 1,200-slot alphabetical cap kept: early years, low ids.
      ...Array.from({ length: 40 }, (_, index) => treeEntry(2021, String(1000 + index))),
      ...Array.from({ length: 40 }, (_, index) => treeEntry(2022, String(1000 + index))),
      treeEntry(2026, "0001"),
      treeEntry(2026, "9999"),
    ];

    const picked = parseNucleiCveTemplates(entries, {
      max: 3,
      catalogCves: ["CVE-2026-0001"],
      kevCves: ["CVE-2026-9999"],
    });

    expect(picked).toHaveLength(3);
    expect(picked[0].match_key).toBe("CVE-2026-9999"); // KEV first
    expect(picked[1].match_key).toBe("CVE-2026-0001"); // catalog second
    // Third slot is the newest remaining year, never a 2021 overflow row.
    expect(Number(picked[2].match_key.slice(4, 8))).toBe(2022);
  });

  test("without catalog metadata, the newest year still wins", () => {
    const picked = parseNucleiCveTemplates(
      [treeEntry(2021, "44228"), treeEntry(2026, "12345"), treeEntry(2024, "1000")],
      { max: 2 },
    );
    expect(picked.map((rule) => rule.match_key)).toEqual(["CVE-2026-12345", "CVE-2024-1000"]);
  });

  test("sync loads the D1 catalog and passes it to the Nuclei parser", () => {
    const source = read("workers/ingest/src/detectionRules.ts");
    expect(source).toContain("catalogCves");
    expect(source).toContain("kevCves");
    expect(source).toContain("FROM vulnerabilities LIMIT 20000");
  });
});

describe("PHASE 17.05 — PoC spam filter", () => {
  test("known zero-star mirror farms are rejected", () => {
    expect(isSpamPocRepository("googlesky/CVE-2026-1234", 0, null)).toBe(true);
    expect(isSpamPocRepository("cveForge/CVE-2026-1234", 3, "mirror")).toBe(true);
  });

  test("a real zero-star PoC with a description is kept", () => {
    expect(isSpamPocRepository("researcher/poc", 0, "RCE proof of concept")).toBe(false);
    expect(isSpamPocRepository("researcher/poc", 12, null)).toBe(false);
  });

  test("parsePocIndex drops farm rows but keeps genuine entries", () => {
    const entries = parsePocIndex([
      {
        full_name: "googlesky/CVE-2026-1",
        html_url: "https://github.com/googlesky/CVE-2026-1",
        stargazers_count: 0,
        description: null,
        created_at: "2026-11-01T00:00:00Z",
      },
      {
        full_name: "analyst/real-poc",
        html_url: "https://github.com/analyst/real-poc",
        stargazers_count: 4,
        description: "working exploit",
        created_at: "2026-11-02T00:00:00Z",
      },
    ]);
    expect(entries.map((entry) => entry.fullName)).toEqual(["analyst/real-poc"]);
  });
});

describe("PHASE 17.05 — strategic analyst isolation", () => {
  test("owns the :50 tick of every second hour only", () => {
    expect(isStrategicAnalystSlot(new Date("2026-11-30T10:50:00Z"))).toBe(true);
    expect(isStrategicAnalystSlot(new Date("2026-11-30T11:50:00Z"))).toBe(false);
    expect(isStrategicAnalystSlot(new Date("2026-11-30T10:40:00Z"))).toBe(false);
    expect(isStrategicAnalystSlot(new Date("2026-11-30T10:00:00Z"))).toBe(false);
    expect(STRATEGIC_ISOLATED_BATCH).toBeGreaterThanOrEqual(3);
    expect(STRATEGIC_ISOLATED_BATCH).toBeLessThanOrEqual(5);
  });

  test("quota errors are recognised so a pass stops hammering a dead provider", () => {
    expect(isProviderQuotaError("PRIMARY:WORKERS_AI_ERROR:429 Too many requests")).toBe(true);
    expect(isProviderQuotaError("GEMINI:HTTP_429")).toBe(true);
    expect(isProviderQuotaError("DAILY_NEURON_ALLOCATION_EXHAUSTED")).toBe(true);
    expect(isProviderQuotaError("SCHEMA_INVALID")).toBe(false);
  });

  test("the pulse no longer runs the strategist by default", () => {
    const pulse = read("workers/ingest/src/authoritativePulse.ts");
    expect(pulse).toContain("options.strategicLimit > 0");
    const ingest = read("workers/ingest/src/index.ts");
    expect(ingest).toContain("isStrategicAnalystSlot(new Date())");
    expect(read("workers/ingest/wrangler.toml")).toContain('"50 */2 * * *"');
  });

  test("health reports real ai_runs state, never a bare UNKNOWN", () => {
    const api = read("workers/api/src/index.ts");
    expect(api).toContain("ai_strategic");
    expect(api).toContain("briefs_covered_kev");
    expect(read("workers/api/src/pipelineHealth.ts")).toContain("ai_provider_state: aiProviderState");
  });
});

describe("PHASE 17.05 — malware pivots and actor aliases", () => {
  test("a family slug goes to the family hub, a report id to the report", () => {
    expect(legacyRedirectPath("/intelligence/malware/medusa")).toBe(
      "/intelligence/malware/families/medusa",
    );
    expect(legacyRedirectPath("/intelligence/malware/mir_66cd231d1563b12f")).toBe(
      "/malware/intelligence/reports/mir_66cd231d1563b12f",
    );
    expect(legacyRedirectPath("/intelligence/malware/families/qakbot")).toBeNull();
  });

  test("/api/v1/actors/:slug falls back to the curated threat_actors registry", () => {
    const api = read("workers/api/src/index.ts");
    expect(api).toContain("FROM threat_actors WHERE slug = ?");
    expect(api).toContain("registry: 'threat_actors'");
  });
});

describe("PHASE 17.05 — Radar telemetry is real, never 'PENDING'", () => {
  const base: IocStats = {
    active_total: 2437,
    active_by_type: { url: 2002, ip: 233, cidr: 202 },
    top_families_24h: [],
    openssf_dossiers: 88,
    malware_reports_total: 112,
    edl_ready: 432,
    last_ingest_at: "2026-11-30T00:20:28Z",
    latest_radar_pulse: { pulse_date: "2026-11-30", created_at: "2026-11-30 00:20:28" },
    generated_at: "2026-11-30T00:30:00Z",
  };

  test("renders the stored pulse date", () => {
    const card = buildIocTelemetry(base).find((entry) => entry.label === "CLOUDFLARE RADAR");
    expect(card?.value).toBe("2026-11-30");
    expect(card?.note).toBe("daily pulse stored");
  });

  test("an empty pulse is an honest NO PULSE, never a token claim", () => {
    const card = buildIocTelemetry({ ...base, latest_radar_pulse: null })
      .find((entry) => entry.label === "CLOUDFLARE RADAR");
    expect(card?.value).toBe("NO PULSE");
    expect(JSON.stringify(card)).not.toContain("PENDING");
    expect(JSON.stringify(card)).not.toContain("token not yet on ingest");
  });

  test("the stats read isolates the pulse query from a failing aggregate", () => {
    const iocs = read("workers/api/src/iocs.ts");
    expect(iocs).toContain("let pulseRow: { pulse_date: string; created_at: string | null } | null = null");
    expect(iocs).toContain("SELECT pulse_date, created_at FROM radar_pulses ORDER BY pulse_date DESC LIMIT 1");
  });
});

describe("PHASE 17.05 — severity and newsroom quality", () => {
  test("stored UNKNOWN renders as Pending CVSS", () => {
    expect(displaySeverity("UNKNOWN")).toBe("Pending CVSS");
    expect(displaySeverity("Unclassified", null)).toBe("Pending CVSS");
    expect(displaySeverity(undefined, "PENDING_CVSS")).toBe("Pending CVSS");
    expect(displaySeverity("CRITICAL")).toBe("CRITICAL");
    expect(displaySeverity(undefined, "HIGH")).toBe("HIGH");
  });

  test("slugs truncate on a word boundary and titles lose URLs / nbsp", () => {
    const title = "Critical\u00a0RCE flaw hits https://example.com/advisory in widely deployed gateway";
    expect(cleanNewsTitle(title)).toBe(
      "Critical RCE flaw hits in widely deployed gateway",
    );
    const slug = slugify("Critical vulnerability in widely deployed enterprise security gateway appliance", 40);
    expect(slug.length).toBeLessThanOrEqual(40);
    expect(slug.endsWith("-")).toBe(false);
    // No partial word: the last token is a complete word from the title.
    expect("critical-vulnerability-in-widely-deployed-enterprise-security-gateway-appliance".split("-"))
      .toContain(slug.split("-").pop());
  });

  test("ingest stores the cleaned title", () => {
    const source = read("workers/ingest/src/newsIngest.ts");
    expect(source).toContain("cleanNewsTitle(entry.item.title)");
    expect(source).toContain("cleanTitle,");
  });

  test("zero-entity RSS filler is noindex and excluded from news sitemaps", () => {
    expect(read("apps/web/app/news/[slug]/page.tsx")).toContain("cataloguedLinks.length > 0");
    expect(read("apps/web/app/sitemaps/news.xml/route.ts")).toContain("catalogued_entities");
    expect(read("apps/web/app/sitemaps/[shard]/route.ts")).toContain("briefing.catalogued_entities");
  });

  test("newly ingested unscored CVEs are enqueued for enrichment", () => {
    const pulse = read("workers/ingest/src/authoritativePulse.ts");
    expect(pulse).toContain("VULN_ENRICH_QUEUE.send({ cve_id: cveId })");
    expect(pulse).toContain("cvss_score IS NULL");
  });
});
