/**
 * PHASE 0.3 — Regression tests for client-side crash in IocWorkbench and
 * defensive live payload rendering across catalog components.
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "../../apps/web/node_modules/react-dom/server";
import {
  buildIocTelemetry,
  formatIngestTimestamp,
  IocWorkbench,
} from "../../apps/web/app/components/IocWorkbench";
import { ExploitRadar } from "../../apps/web/app/components/ExploitRadar";
import { CampaignGraph } from "../../apps/web/app/components/CampaignGraph";
import { ThreatActorGraph } from "../../apps/web/app/components/ThreatActorGraph";
import { MalwareList } from "../../apps/web/app/components/MalwareList";
import { VulnerabilityList } from "../../apps/web/app/components/VulnerabilityList";
import type { IocFeedItem, IocStats } from "../../apps/web/app/lib/api";

// Exact payload shape captured from https://zayron-x.co/api/v1/iocs/stats
const LIVE_STATS_PAYLOAD: IocStats = {
  active_total: 2437,
  active_by_type: { url: 2002, ip: 233, cidr: 202 },
  top_families_24h: [
    { family: "Cobalt Strike", count: 215 },
    { family: "Sliver", count: 4 },
    { family: "QakBot", count: 4 },
    { family: "Emotet", count: 1 },
  ],
  openssf_dossiers: 88,
  malware_reports_total: 112,
  edl_ready: 432,
  last_ingest_at: "2026-11-30T08:20:29Z",
  latest_radar_pulse: { pulse_date: "2026-11-30", created_at: "2026-11-30 00:20:28" },
  generated_at: "2026-11-30T10:29:20.623Z",
};

// Exact payload shape captured from https://zayron-x.co/api/v1/iocs/feed?preview=1&format=json&min_confidence=70&limit=5
const LIVE_FEED_ITEMS: IocFeedItem[] = [
  {
    type: "cidr",
    defanged: "45[.]192[.]178[.]0/23",
    confidence: 95,
    family: null,
    sources: ["spamhaus-drop"],
    status: "ACTIVE",
    seen_count: 1,
    expires_at: "2026-12-30T08:20:23.856Z",
  },
];

describe("PHASE 0.3 — IocWorkbench live payload & timestamp safety", () => {
  test("formatIngestTimestamp handles ISO UTC, SQLite datetime, null, and malformed strings without throwing", () => {
    expect(formatIngestTimestamp("2026-11-30T08:20:29Z")).toBe("2026-11-30 08:20Z");
    expect(formatIngestTimestamp("2026-11-30 00:20:28")).toBe("2026-11-30 00:20Z");
    expect(formatIngestTimestamp("2026-11-30T08:20:29+00:00")).toBe("2026-11-30 08:20Z");
    expect(formatIngestTimestamp(null)).toBe("—");
    expect(formatIngestTimestamp("")).toBe("—");
    expect(formatIngestTimestamp("not-a-date")).toBe("—");
  });

  test("buildIocTelemetry and IocWorkbench render cleanly on live /api/v1/iocs/stats + /iocs/feed payloads", () => {
    const cards = buildIocTelemetry(LIVE_STATS_PAYLOAD);
    expect(cards.find((c) => c.label === "LAST VERIFIED INGEST")?.value).toBe("2026-11-30 08:20Z");
    expect(cards.find((c) => c.label === "TOP 24H FAMILIES")?.value).toBe("Cobalt Strike, Sliver");
    expect(cards.find((c) => c.label === "CLOUDFLARE RADAR")?.value).toBe("2026-11-30");

    const loadingHtml = renderToStaticMarkup(<IocWorkbench />);
    expect(loadingHtml).toContain("Loading indicators");
    expect(loadingHtml).not.toContain("couldn’t load");

    const populatedHtml = renderToStaticMarkup(
      <IocWorkbench initialStats={LIVE_STATS_PAYLOAD} initialRows={LIVE_FEED_ITEMS} />,
    );
    expect(populatedHtml).toContain("2437");
    expect(populatedHtml).toContain("2026-11-30 08:20Z");
    expect(populatedHtml).toContain("Cobalt Strike, Sliver");
    expect(populatedHtml).toContain("45[.]192[.]178[.]0/23");
    expect(populatedHtml).not.toContain("<caption");
  });

  test("IocWorkbench tolerates malformed/partial telemetry and indicator rows without throwing", () => {
    const malformedStats = {
      active_total: undefined,
      active_by_type: null,
      top_families_24h: null,
      openssf_dossiers: undefined,
      malware_reports_total: 0,
      edl_ready: undefined,
      last_ingest_at: "garbage-timestamp",
      latest_radar_pulse: null,
      generated_at: "2026-11-30T00:00:00Z",
    } as unknown as IocStats;

    const malformedRows = [
      {
        type: "ip",
        defanged: "198[.]51[.]100[.]9",
        confidence: 80,
        status: "ACTIVE",
        family: null,
        sources: null,
        expires_at: "not-a-valid-date",
      },
    ] as unknown as IocFeedItem[];

    const html = renderToStaticMarkup(
      <IocWorkbench initialStats={malformedStats} initialRows={malformedRows} />,
    );
    expect(html).toContain("198[.]51[.]100[.]9");
    expect(html).toContain("—");
  });

  test("sibling catalog components render empty/baseline states without throwing", () => {
    expect(renderToStaticMarkup(<VulnerabilityList />)).toContain("Vulnerability intelligence");
    expect(renderToStaticMarkup(<ExploitRadar />)).toContain("Exploit &amp; weaponization radar");
    expect(renderToStaticMarkup(<MalwareList />)).toContain("Malware intelligence");
    expect(renderToStaticMarkup(<ThreatActorGraph />)).toContain("Connected threat graph");
    expect(renderToStaticMarkup(<CampaignGraph />)).toContain("Campaign intelligence");

    const source = readFileSync("apps/web/app/components/IocWorkbench.tsx", "utf8");
    expect(source).not.toContain('.replace(" ", "T") + "Z").toISOString()');
  });
});
