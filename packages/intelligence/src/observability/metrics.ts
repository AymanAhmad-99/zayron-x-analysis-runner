/**
 * PHASE 16D — zero-D1-cost pipeline telemetry.
 *
 * Workers Analytics Engine is the only observability surface that can answer
 * "how many rows did the list read" without writing a row to D1 itself. Every
 * call is FAIL-OPEN: a missing binding, a local test runtime or a dataset write
 * error returns `false` and never affects the request or the ingest pass.
 *
 * Datasets: `zayron_pipeline_metrics` (production),
 * `zayron_pipeline_metrics_preview` (preview). One `indexes[0]` per point keeps
 * the per-kind query cheap.
 */

export interface AnalyticsEngineDatasetLike {
  writeDataPoint(point: { blobs?: string[]; doubles?: number[]; indexes?: string[] }): void;
}

export type CacheStatus = "HIT" | "MISS" | "BYPASS";
export type PipelineOutcome = "OK" | "UNMODIFIED" | "ERROR" | "TIMEOUT" | "RETRY";

export type MetricPoint =
  | {
      kind: "api_request";
      route: string;
      cache_status: CacheStatus;
      status_code: number;
      duration_ms: number;
      d1_rows_read?: number;
    }
  | {
      kind: "pipeline";
      pipeline: string;
      stage: string;
      outcome: PipelineOutcome;
      item_count?: number;
      duration_ms?: number;
    }
  | {
      kind: "syndication";
      platform: string;
      status: string;
      item_type?: string;
    };

/** Bounded, non-empty blob. WAE rejects oversized values, so clamp at the edge. */
function blob(value: unknown, max = 96): string {
  const text = String(value ?? "").replace(/\s+/g, " ").trim();
  return text.length <= max ? text : text.slice(0, max);
}

/**
 * PHASE 16D.1 — Normalize dynamic API paths to bounded route templates so
 * Workers Analytics Engine `indexes[0]` and `blobs[1]` stay low-cardinality.
 */
export function normalizeMetricRoute(pathname: string): string {
  const clean = String(pathname ?? "/").split("?")[0].replace(/\/+$/, "") || "/";
  return clean
    .replace(/\/CVE-\d{4}-\d{4,19}\b/gi, "/:cve")
    .replace(/\/(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi, "/:hash")
    .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "/:uuid")
    .replace(
      /\/(intelligence|iocs|actors|threat-actors|campaigns|news|malware)\/(?!:cve\b|:hash\b|:uuid\b|trends\b|summary\b|stats\b|feed\b|edl\b|check\b|lookup\b|search\b|recent\b|latest\b|export\b|bulk\b|health\b|rss\.xml\b)[^/]+$/gi,
      "/$1/:slug",
    )
    .replace(/\/(vulnerabilities)\/(?!trends\b|rss\.xml\b)[^/]+$/gi, "/$1/:cve")
    .slice(0, 96);
}

function finite(value: unknown): number {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

/**
 * Record one data point. Returns TRUE only when the dataset accepted it.
 * Never throws: a telemetry outage must never fail a read or an ingest.
 */
export function recordMetricPoint(
  dataset: AnalyticsEngineDatasetLike | null | undefined,
  point: MetricPoint,
): boolean {
  try {
    if (!dataset || typeof dataset.writeDataPoint !== "function" || !point) return false;
    if (point.kind === "api_request") {
      const normalizedRoute = blob(normalizeMetricRoute(point.route));
      dataset.writeDataPoint({
        indexes: [normalizedRoute],
        blobs: [
          "api_request",
          normalizedRoute,
          blob(point.cache_status, 12),
          blob(point.status_code, 12),
        ],
        doubles: [finite(point.duration_ms), finite(point.d1_rows_read)],
      });
      return true;
    }
    if (point.kind === "pipeline") {
      dataset.writeDataPoint({
        indexes: [blob(point.pipeline)],
        blobs: [
          "pipeline",
          blob(point.pipeline),
          blob(point.stage),
          blob(point.outcome, 16),
        ],
        doubles: [finite(point.item_count), finite(point.duration_ms)],
      });
      return true;
    }
    dataset.writeDataPoint({
      indexes: [blob(point.platform)],
      blobs: ["syndication", blob(point.platform), blob(point.status, 24), blob(point.item_type)],
      doubles: [],
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * One-line structured log for enrichment/backfill paths. The same field names
 * on every stage means Workers Logs queries can join them by `traceId`.
 */
export function structuredLog(
  log: (line: string) => void,
  fields: {
    traceId: string;
    cveId?: string | null;
    stage: string;
    status: string;
    durationMs?: number;
    [key: string]: unknown;
  },
): void {
  try {
    const line = JSON.stringify({
      level: fields.status === "ERROR" || fields.status === "TIMEOUT" ? "error" : "info",
      evt: "pipeline_stage",
      ...fields,
      durationMs: finite(fields.durationMs),
    });
    log(line);
  } catch {
    // A logging failure is never a pipeline failure.
  }
}
