import { describe, expect, test } from "bun:test";
import { renderToStaticMarkup } from "../../apps/web/node_modules/react-dom/server";
import { SiteFooter } from "../../apps/web/app/components/SiteFooter";
import {
  ZX_BLUESKY_URL,
  ZX_LINKEDIN_URL,
  ZX_SOCIAL_LINKS,
  ZX_TELEGRAM_URL,
  ZX_X_URL,
  buildEmailDigestHtml,
  buildEmailDigestText,
  type EmailDigestContent,
} from "../../packages/intelligence/src/email";
import {
  GENERAL_VULNERABILITY,
  PENDING_CVSS_LABEL,
  normalizeVulnerabilityClassification,
  persistedSeverity,
  resolveVulnerabilityCategory,
  resolveVulnerabilitySeverity,
  selectCvss,
} from "../../packages/intelligence/src/vulnerability/classification";
import { KEV_UPSERT_SQL } from "../../workers/ingest/src/cisaKevBackfill";

const footerMarkup = renderToStaticMarkup(<SiteFooter />);

const CONTENT: EmailDigestContent = {
  dateLabel: "2026-11-29",
  news: [
    { slug: "edge-zero-day", title: "Edge zero-day exploited in the wild", severity: "CRITICAL", source_name: "CISA Advisories", verdict: "Vendor patch is available; prioritize internet-facing gateways." },
    { slug: "ransomware-shift", title: "Ransomware operators shift to identity abuse", severity: "HIGH", source_name: "Neural Newsroom", verdict: "Detect anomalous token issuance and impossible-travel sign-ins." },
    { slug: "supply-chain", title: "Malicious package published to registry", severity: "MEDIUM", source_name: "OpenSSF", verdict: "Pin dependency versions and audit post-install scripts." },
  ],
  kevs: [
    { cve_id: "CVE-2026-99001", severity: "CRITICAL", affected_vendor: "Acme", affected_product: "Edge Gateway", cvss_score: 9.8 },
    { cve_id: "CVE-2026-99002", severity: "UNKNOWN", affected_vendor: "Northwind", affected_product: "Identity Broker", cvss_score: null },
    { cve_id: "CVE-2026-99003", severity: "HIGH", affected_vendor: "Contoso", affected_product: "Backup Agent", cvss_score: 7.4 },
  ],
  malware: [{ id: "MAL-2026-5001", title: "Loader delivered through a signed installer", severity: "HIGH" }],
};

describe("PHASE 15 — Bluesky in the site social bar", () => {
  test("1. official Bluesky link carries the required attributes", () => {
    expect(footerMarkup).toContain(`href="${ZX_BLUESKY_URL}"`);
    expect(footerMarkup).toContain('aria-label="ZAYRON-X on Bluesky"');
    expect(footerMarkup).toContain('target="_blank"');
    expect(footerMarkup).toContain('rel="noopener noreferrer"');
    expect(footerMarkup).toContain("M12 10.8c-1.087-2.114-4.046-6.053-6.798-7.995");
  });

  test("2. order is Bluesky, X, LinkedIn, Telegram and every icon shares one geometry", () => {
    const positions = [ZX_BLUESKY_URL, ZX_X_URL, ZX_LINKEDIN_URL, ZX_TELEGRAM_URL].map((href) =>
      footerMarkup.indexOf(`href="${href}"`),
    );
    expect(positions.every((value) => value >= 0)).toBe(true);
    expect([...positions].sort((a, b) => a - b)).toEqual(positions);
    expect(footerMarkup.match(/viewBox="0 0 24 24"/g)?.length).toBe(4);
    expect(footerMarkup.match(/fill="currentColor"/g)?.length).toBe(4);
  });
});

describe("PHASE 15 — Executive SOC daily briefing", () => {
  const html = buildEmailDigestHtml(CONTENT, "https://api.zayron-x.co/api/v1/briefings/unsubscribe?token=abc");
  const text = buildEmailDigestText(CONTENT, "https://api.zayron-x.co/api/v1/briefings/unsubscribe?token=abc");

  test("3. header, edition badge and KPI strip are present", () => {
    expect(html).toContain("Daily Threat Briefing");
    expect(html).toContain("text-transform:uppercase");
    expect(html).toContain("2026-11-29");
    expect(html).toContain("Executive SOC Briefing");
    expect(html).toContain("CISA KEV");
    expect(html).toContain("Critical CVEs");
    expect(html).toContain("Briefings");
    expect(html).toContain(">3</div>");
    expect(html).toContain("width=\"580\"");
    // PHASE 16B — only a true CRITICAL CVSS counts as a critical CVE; KEV is a
    // separate exploitation badge, not a severity.
    expect(text).toContain("CISA KEV: 3 | Critical CVEs: 1 | Briefings: 3");
  });

  test("4. vulnerability rows render CVE, severity badge, vendor, takeaway and advisory link", () => {
    for (const cve of ["CVE-2026-99001", "CVE-2026-99002", "CVE-2026-99003"]) {
      expect(html).toContain(cve);
      expect(html).toContain(`https://zayron-x.co/intelligence/vulnerabilities/${cve}`);
    }
    expect(html).toContain("P0 · CISA KEV");
    expect(html).toContain("Pending CVSS");
    expect(html).not.toContain("CRITICAL (KEV)");
    expect(html).toContain("Acme · Edge Gateway");
    expect(html).toContain("Open advisory &rarr;");
    expect(html).toContain("Exploitation is confirmed in the wild.");
  });

  test("5. newsroom block keeps two to three briefings with a dossier CTA", () => {
    expect(html).toContain("Neural Newsroom Briefings");
    expect(html).toContain("Read dossier &rarr;");
    expect(html).toContain("Edge zero-day exploited in the wild");
    expect(html).toContain("https://zayron-x.co/news/edge-zero-day");
    expect(text).toContain("Read dossier: https://zayron-x.co/news/edge-zero-day");
  });

  test("6. footer carries Bluesky, X, LinkedIn, Telegram, canonical site and unsubscribe", () => {
    for (const link of ZX_SOCIAL_LINKS) {
      expect(html).toContain(`href="${link.href}"`);
      expect(text).toContain(`${link.label}: ${link.href}`);
    }
    expect(html).toContain('href="https://zayron-x.co"');
    expect(html).toContain("https://api.zayron-x.co/api/v1/briefings/unsubscribe?token=abc");
    expect(text).toContain("Unsubscribe: https://api.zayron-x.co/api/v1/briefings/unsubscribe?token=abc");
  });

  test("7. output stays under Gmail's 60 KB clip and client-safe", () => {
    expect(Buffer.byteLength(html, "utf8")).toBeLessThan(60 * 1024);
    expect(html).not.toContain("<svg");
    expect(html).not.toContain("<link");
    expect(html.toLowerCase()).not.toContain("display:flex");
    expect(html.toLowerCase()).not.toContain("display:flexbox");
    expect(html.toLowerCase()).not.toContain("display:grid");
    expect(html).not.toContain("#0B0F17");
  });

  test("8. hostile content is escaped in HTML, never executed", () => {
    const hostile = buildEmailDigestHtml(
      {
        dateLabel: "2026-11-29",
        news: [{ slug: "x", title: "</td><script>alert(1)</script>", severity: "HIGH", source_name: "<b>CISA</b>", verdict: "<img src=x onerror=alert(1)>" }],
        kevs: [{ cve_id: "CVE-2026-1", severity: "CRITICAL", affected_vendor: "<script>", affected_product: null, cvss_score: 9.1 }],
        malware: [],
      },
      "https://x.test/unsub",
    );
    expect(hostile).not.toContain("<script>alert(1)</script>");
    expect(hostile).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(hostile).not.toContain("<img src=x");
  });
});

describe("PHASE 15 — Deterministic severity resolution", () => {
  test("9. a genuinely unscored CVE is Pending CVSS, never Unclassified", () => {
    const resolution = resolveVulnerabilitySeverity({ severity: "UNKNOWN", cvss_score: null });
    expect(resolution.band).toBe("PENDING_CVSS");
    expect(resolution.label).toBe(PENDING_CVSS_LABEL);
    expect(resolution.pending).toBe(true);
    expect(resolution.label.toLowerCase()).not.toContain("unclassified");
  });

  test("10. CVSS v4 outranks v3.1, v3.0 and CNA severity", () => {
    expect(selectCvss({ cvss_score: 5.5, cvss_vector: "CVSS:3.1/AV:N" }).source).toBe("CVSS_V31");
    expect(selectCvss({ cvss_score: 5.5, cvss_v4_score: 9.4, cvss_vector: "CVSS:4.0/AV:N" }).score).toBe(9.4);
    expect(selectCvss({ cvss_score: 6.1, cvss_vector: "CVSS:3.0/AV:N" }).source).toBe("CVSS_V30");
    const v4 = resolveVulnerabilitySeverity({ severity: "LOW", cvss_v4_score: 9.4 });
    expect(v4.band).toBe("CRITICAL");
    expect(v4.source).toBe("CVSS_V4");
  });

  test("11. CISA KEV is a fact, never a severity elevation", () => {
    const resolution = resolveVulnerabilitySeverity({ severity: "UNKNOWN", is_exploited_in_wild: 1 });
    expect(resolution.band).toBe("PENDING_CVSS");
    expect(resolution.label).toBe(PENDING_CVSS_LABEL);
    expect(resolution.kev).toBe(true);
    expect(resolution.source).toBe("PENDING");
    expect(resolution.pending).toBe(true);
  });

  test("12. EPSS flags exploit risk but never changes the impact band", () => {
    const risky = resolveVulnerabilitySeverity({ severity: null, epss_score: 0.82 });
    expect(risky.band).toBe("PENDING_CVSS");
    expect(risky.label).toBe(PENDING_CVSS_LABEL);
    expect(risky.exploit_risk).toBe(true);
    expect(resolveVulnerabilitySeverity({ severity: null, epss_score: 0.12 }).band).toBe("PENDING_CVSS");
  });

  test("13. CNA / vendor severity is used when no CVSS exists", () => {
    const resolution = resolveVulnerabilitySeverity({ severity: "medium" });
    expect(resolution.band).toBe("MEDIUM");
    expect(resolution.source).toBe("CNA");
    expect(resolution.pending).toBe(false);
  });

  test("14. persistedSeverity never writes UNKNOWN", () => {
    expect(persistedSeverity({ severity: "UNKNOWN" })).toBe("PENDING_CVSS");
    // PHASE 16B — KEV is an exploitation fact, never a persisted severity.
    expect(persistedSeverity({ severity: "", is_exploited_in_wild: 1 })).toBe("PENDING_CVSS");
    expect(persistedSeverity({ severity: "HIGH" })).toBe("HIGH");
    expect(KEV_UPSERT_SQL).toContain("'PENDING_CVSS'");
    expect(KEV_UPSERT_SQL).not.toContain(", 'UNKNOWN', 1,");
    expect(KEV_UPSERT_SQL).toContain("IN ('', 'UNKNOWN', 'UNCLASSIFIED')");
  });
});

describe("PHASE 15 — Deterministic category resolution", () => {
  test("15. CWE ids map to clean threat categories", () => {
    const cases: Array<[string, string]> = [
      ["CWE-78", "RCE"],
      ["CWE-89", "SQL Injection"],
      ["CWE-79", "XSS"],
      ["CWE-22", "Path Traversal"],
      ["CWE-416", "Memory Corruption"],
      ["CWE-287", "Auth Bypass"],
      ["CWE-269", "Privilege Escalation"],
      ["CWE-400", "DoS"],
    ];
    for (const [cwe, category] of cases) {
      expect(resolveVulnerabilityCategory({ cwe_ids: [cwe] })).toBe(category);
    }
    // JSON objects from `cwe_ids_json` are tolerated too.
    expect(
      resolveVulnerabilityCategory({ cwe_ids_json: JSON.stringify([{ id: "CWE-94", source: "nvd" }]) }),
    ).toBe("RCE");
  });

  test("16. description keywords classify when CWE is missing", () => {
    expect(resolveVulnerabilityCategory({ description: "A flaw allows remote code execution on the gateway." })).toBe("RCE");
    expect(resolveVulnerabilityCategory({ description: "The endpoint is vulnerable to SQL injection." })).toBe("SQL Injection");
    expect(resolveVulnerabilityCategory({ description: "Improper privilege escalation for local users." })).toBe("Privilege Escalation");
    expect(resolveVulnerabilityCategory({ description: "A heap overflow leads to memory corruption." })).toBe("Memory Corruption");
  });

  test("17. unknown input falls back to General Vulnerability, never Unclassified", () => {
    expect(resolveVulnerabilityCategory({})).toBe(GENERAL_VULNERABILITY);
    expect(resolveVulnerabilityCategory({ description: "A logic flaw in a workflow." })).toBe(GENERAL_VULNERABILITY);
    expect(resolveVulnerabilityCategory({ cwe_ids: ["CWE-99999"] })).toBe(GENERAL_VULNERABILITY);
    expect(GENERAL_VULNERABILITY.toLowerCase()).not.toContain("unclassified");
  });

  test("18. one row normalizer resolves every stored field without extra reads", () => {
    const normalized = normalizeVulnerabilityClassification({
      cve_id: "CVE-2026-99004",
      severity: "UNKNOWN",
      cvss_score: null,
      is_exploited_in_wild: 1,
      epss_score: 0.91,
      cwe_ids_json: JSON.stringify([{ id: "CWE-502", source: "nvd" }]),
      description: "Unsafe deserialization of untrusted input.",
    });
    expect(normalized.severity).toBe("PENDING_CVSS");
    expect(normalized.severity_label).toBe(PENDING_CVSS_LABEL);
    expect(normalized.category).toBe("Deserialization");
    expect(normalized.kev).toBe(true);
    expect(normalized.pending_cvss).toBe(true);

    const pending = normalizeVulnerabilityClassification({ severity: "UNKNOWN" });
    expect(pending.severity_label).toBe("Pending CVSS");
    expect(pending.category).toBe("General Vulnerability");
  });
});
