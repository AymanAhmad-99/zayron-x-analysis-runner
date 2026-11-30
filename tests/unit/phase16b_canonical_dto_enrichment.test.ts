import { describe, expect, test } from "bun:test";
import {
  PENDING_CVSS_LABEL,
  resolveExploitation,
  resolveOperationalPriority,
  resolveVulnerabilityCategory,
  resolveVulnerabilitySeverity,
} from "../../packages/intelligence/src/vulnerability/classification";
import {
  applyVulnerabilityDto,
  buildVulnerabilityDto,
  priorityLabel,
  resolveCompleteness,
  resolveContributingSources,
} from "../../packages/intelligence/src/vulnerability/dto";
import {
  ogBadgeLine,
  ogSeverityBand,
  OG_KEV_BADGE,
} from "../../apps/web/app/lib/ogCardPolicy";
import {
  KEV_UPSERT_SQL,
  kevReferencesJson,
  selectKevEntries,
  type KevEntry,
} from "../../workers/ingest/src/cisaKevBackfill";
import {
  parseEpssResponse,
  parseNvdCvePayload,
  selectCvesMissingCvss,
} from "../../workers/ingest/src/ctiEnrichment";
import {
  isSyndicationItemReady,
  normalizeSyndicationSeverity,
} from "../../workers/syndicate/src/signalGate";
import type { SyndicationItem } from "../../workers/syndicate/src/types";

describe("PHASE 16B — severity is impact only", () => {
  test("KEV membership never elevates an unscored row", () => {
    const resolution = resolveVulnerabilitySeverity({ severity: "UNKNOWN", is_exploited_in_wild: 1 });
    expect(resolution.band).toBe("PENDING_CVSS");
    expect(resolution.label).toBe(PENDING_CVSS_LABEL);
    expect(resolution.kev).toBe(true);
    expect(resolution.source).toBe("PENDING");
  });

  test("EPSS never elevates the band, only flags exploit risk", () => {
    const resolution = resolveVulnerabilitySeverity({ severity: null, epss_score: 0.96 });
    expect(resolution.band).toBe("PENDING_CVSS");
    expect(resolution.exploit_risk).toBe(true);
    expect(resolveExploitation({ epss_score: 0.96 }).epss_score).toBe(0.96);
  });

  test("v4.0 beats v3.1 and a Primary CVSS 9.8 is CRITICAL", () => {
    expect(resolveVulnerabilitySeverity({ cvss_score: 9.8, cvss_vector: "CVSS:3.1/AV:N" }).source).toBe("CVSS_V31");
    const v4 = resolveVulnerabilitySeverity({ severity: "LOW", cvss_v4_score: 9.4 });
    expect(v4.band).toBe("CRITICAL");
    expect(v4.source).toBe("CVSS_V4");
  });

  test("a genuine 0.0 score is NONE, not PENDING_CVSS", () => {
    expect(resolveVulnerabilitySeverity({ cvss_score: 0 }).band).toBe("NONE");
  });
});

describe("PHASE 16B — operational priority is separate from severity", () => {
  test("P0 is KEV membership whatever the CVSS", () => {
    expect(resolveOperationalPriority({ is_exploited_in_wild: 1, cvss_score: 4.0 })).toBe("P0");
    expect(priorityLabel("P0")).toBe("P0 · CISA KEV");
  });

  test("P1 covers critical impact and EPSS >= 0.70", () => {
    expect(resolveOperationalPriority({ cvss_score: 9.8 })).toBe("P1");
    expect(resolveOperationalPriority({ epss_score: 0.7 })).toBe("P1");
  });

  test("a public PoC no longer promotes a HIGH row to P1", () => {
    // PHASE 17.05 — the golden-100 benchmark defines priority from impact and
    // KEV only. A public PoC is a discovery signal, not an impact promotion, and
    // a mirror-farm PoC must never look like an escalation.
    expect(resolveOperationalPriority({ severity: "HIGH", has_poc: 1 })).toBe("P2");
    expect(resolveOperationalPriority({ severity: "HIGH", public_poc_status: "OBSERVED" })).toBe("P2");
  });

  test("P2 and P3 cover the remaining triage bands", () => {
    expect(resolveOperationalPriority({ cvss_score: 7.5 })).toBe("P2");
    expect(resolveOperationalPriority({ epss_score: 0.1 })).toBe("P2");
    expect(resolveOperationalPriority({ severity: "MEDIUM" })).toBe("P3");
  });
});

describe("PHASE 16B — deterministic CWE classification", () => {
  test("LDAP and XML injection are no longer mislabelled", () => {
    expect(resolveVulnerabilityCategory({ cwe_ids: ["CWE-90"] })).toBe("LDAP Injection");
    expect(resolveVulnerabilityCategory({ cwe_ids: ["CWE-91"] })).toBe("XML Injection");
  });

  test("newly mapped authorization and protocol families", () => {
    const cases: Array<[string, string]> = [
      ["CWE-862", "Missing Authorization"],
      ["CWE-639", "IDOR / Authorization Bypass"],
      ["CWE-347", "Cryptographic Signature Bypass"],
      ["CWE-755", "Improper Exception Handling"],
      ["CWE-391", "Improper Exception Handling"],
      ["CWE-444", "HTTP Request Smuggling"],
      ["CWE-668", "Exposure of Resource"],
      ["CWE-1321", "Prototype Pollution"],
    ];
    for (const [cwe, category] of cases) {
      expect(resolveVulnerabilityCategory({ cwe_ids: [cwe] })).toBe(category);
    }
  });

  test("deserialization is recognised and specific CWEs beat generic parents", () => {
    expect(resolveVulnerabilityCategory({ cwe_ids: ["CWE-502"] })).toBe("Deserialization");
    expect(resolveVulnerabilityCategory({ cwe_ids: ["CWE-20", "CWE-78"] })).toBe("RCE");
    expect(resolveVulnerabilityCategory({ cwe_ids: ["CWE-74", "CWE-89"] })).toBe("SQL Injection");
  });
});

describe("PHASE 16B — canonical DTO", () => {
  const row = {
    cve_id: "CVE-2026-70001",
    description: "A KEV-listed flaw waiting for its authoritative score.",
    severity: "UNKNOWN",
    is_exploited_in_wild: 1,
    kev_date_added: "2026-11-01",
  };

  test("the DTO is honest about severity and attribution", () => {
    const dto = buildVulnerabilityDto(row);
    expect(dto.severity).toBe("PENDING_CVSS");
    expect(dto.severity_label).toBe(PENDING_CVSS_LABEL);
    expect(dto.pending_cvss).toBe(true);
    expect(dto.kev).toBe(true);
    expect(dto.priority).toBe("P0");
    expect(dto.contributing_sources).toContain("CISA KEV");
  });

  test("apply keeps the stored sentinel only as provenance", () => {
    const applied = applyVulnerabilityDto(row);
    expect(applied.stored_severity).toBe("UNKNOWN");
    expect(applied.severity).toBe("PENDING_CVSS");
    expect(JSON.stringify(applied)).not.toContain('"severity":"UNKNOWN"');
  });

  test("attribution is never a blanket source list", () => {
    // The CVE record supplies identity + description; KEV supplies the only
    // exploitation fact. No NVD/EPSS/OSV claim is made without stored evidence.
    expect(resolveContributingSources(row)).toEqual(["CVE.org", "CISA KEV"]);
    // A bare score with no provenance is a CVE-record fact, not an NVD claim.
    expect(resolveContributingSources({ cve_id: "CVE-2026-1", description: "facts", cvss_score: 7.5 })).toEqual([
      "CVE.org",
    ]);
    expect(
      resolveContributingSources({ cve_id: "CVE-2026-1", description: "facts", cvss_score: 7.5, cvss_vector: "CVSS:3.1/AV:N" }),
    ).toEqual(["CVE.org", "NVD"]);
  });

  test("completeness is rule-based, not a constant", () => {
    const full = resolveCompleteness({
      cvss_score: 7.5,
      cwe_ids_json: JSON.stringify(["CWE-79"]),
      affected_versions_json: JSON.stringify(["1.0"]),
      fixed_versions_json: JSON.stringify(["1.1"]),
      references_json: JSON.stringify([{ url: "https://example.test" }]),
      published_at: "2026-01-01T00:00:00Z",
      epss_score: 0.2,
    });
    expect(full.completeness_confidence).toBe(1);
    expect(full.unknowns).toEqual([]);
    const empty = resolveCompleteness({});
    expect(empty.completeness_confidence).toBe(0);
    expect(empty.unknowns).toContain("cvss_score");
  });
});

describe("PHASE 16B — OG cards separate exploitation from severity", () => {
  test("a KEV row with CVSS 5.3 is MEDIUM with a separate P0 badge", () => {
    const band = ogSeverityBand({ cvss: 5.3 });
    expect(band.key).toBe("medium");
    const line = ogBadgeLine(band, true);
    expect(line).toContain(OG_KEV_BADGE);
    expect(line).toContain("MEDIUM SEVERITY ADVISORY");
    expect(line).not.toContain("CRITICAL");
  });

  test("an unscored KEV row is PENDING CVSS, not CRITICAL", () => {
    expect(ogSeverityBand({}).key).toBe("pending");
  });
});

describe("PHASE 16B — enrichment persists real authoritative scores", () => {
  test("NVD extraction prefers a Primary v4.0 metric", () => {
    const parsed = parseNvdCvePayload("CVE-2026-70002", {
      vulnerabilities: [
        {
          cve: {
            id: "CVE-2026-70002",
            published: "2026-10-01T00:00:00.000",
            lastModified: "2026-10-02T00:00:00.000",
            metrics: {
              cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 7.5, vectorString: "CVSS:3.1/AV:N" } }],
              cvssMetricV40: [{ type: "Secondary", cvssData: { baseScore: 6.1, vectorString: "CVSS:4.0/AV:N", version: "4.0" } }],
            },
            weaknesses: [{ description: [{ value: "CWE-90" }] }],
          },
        },
      ],
    });
    expect(parsed.patch.cvss_score).toBe(7.5);
    expect(parsed.patch.cvss_severity).toBe("HIGH");
    expect(parsed.patch.cvss_source_type).toBe("Primary");
    expect(parsed.patch.cwe_ids?.[0]).toEqual({ id: "CWE-90", source: "NVD" });
  });

  test("FIRST EPSS parsing ignores malformed probabilities", () => {
    expect(parseEpssResponse("CVE-2026-1", { data: [{ cve: "CVE-2026-1", epss: "0.73", percentile: "0.98" }] })).toEqual({
      epss_score: 0.73,
      epss_percentile: 0.98,
    });
    expect(parseEpssResponse("CVE-2026-1", { data: [{ cve: "CVE-2026-1", epss: "1.7" }] }).epss_score).toBeNull();
  });

  test("the missing-CVSS selector returns canonical CVE ids only", async () => {
    const db = {
      prepare: () => ({
        bind: () => ({
          all: async () => ({
            results: [{ cve_id: "cve-2026-70003" }, { cve_id: "not-a-cve" }, { cve_id: "CVE-2026-70004" }],
          }),
        }),
      }),
    };
    expect(await selectCvesMissingCvss({ DB: db }, 10)).toEqual(["CVE-2026-70003", "CVE-2026-70004"]);
  });
});

describe("PHASE 16B — CISA KEV required action and notes", () => {
  const entry: KevEntry = {
    cve: "CVE-2026-70005",
    title: "Acme Gateway RCE",
    description: "Remote code execution.",
    vendor: "Acme",
    product: "Gateway",
    dateAdded: "2026-11-02",
    dueDate: "2026-11-23",
    ransomware: "Known",
    requiredAction: "Apply mitigations per vendor instructions.",
    notesUrl: "https://example.test/kev-notes",
  };

  test("the catalog projects requiredAction and real notes URLs", () => {
    const [parsed] = selectKevEntries({
      vulnerabilities: [
        {
          cveID: "CVE-2026-70005",
          vulnerabilityName: "Acme Gateway RCE",
          requiredAction: "Apply mitigations per vendor instructions.",
          notes: "https://example.test/kev-notes",
        },
      ],
    });
    expect(parsed.requiredAction).toBe("Apply mitigations per vendor instructions.");
    expect(parsed.notesUrl).toBe("https://example.test/kev-notes");
  });

  test("references carry both the advisory URL and the required action", () => {
    const refs = JSON.parse(kevReferencesJson(entry));
    expect(refs.some((ref: any) => ref.url === "https://example.test/kev-notes")).toBe(true);
    expect(refs.some((ref: any) => ref.tags.includes("required-action") && ref.title === entry.requiredAction)).toBe(true);
    expect(KEV_UPSERT_SQL).toContain("references_json");
    // Phase 15 invariant: KEV never writes the severity band itself.
    expect(KEV_UPSERT_SQL).not.toContain("severity = excluded.severity");
  });
});

describe("PHASE 16B — syndication readiness gate", () => {
  const base: SyndicationItem = {
    itemId: "cve:CVE-2026-70006",
    itemType: "kev",
    title: "CVE-2026-70006 (Acme Gateway)",
    summary: "A KEV-listed flaw.",
    url: "https://zayron-x.co/intelligence/vulnerabilities/CVE-2026-70006",
    imageUrl: null,
    tags: ["ThreatIntel", "CISAKEV"],
    severity: "UNKNOWN",
    cvssScore: null,
    epssScore: 0.9,
    isKev: true,
    publishedAt: "2026-11-02T00:00:00Z",
    detectionHint: null,
  };

  test("raw UNKNOWN and PENDING_CVSS are never publishable", () => {
    expect(normalizeSyndicationSeverity(base)).toBeNull();
    expect(isSyndicationItemReady(base)).toBe(false);
    expect(normalizeSyndicationSeverity({ ...base, severity: "PENDING_CVSS" })).toBeNull();
  });

  test("a real CVSS band is publishable and overrides a stale label", () => {
    const scored = { ...base, cvssScore: 9.8 };
    expect(normalizeSyndicationSeverity(scored)).toBe("CRITICAL");
    expect(isSyndicationItemReady(scored)).toBe(true);
  });
});
