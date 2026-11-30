/**
 * PHASE 16D.1 — Pure, unit-testable `/api/v1/health/pipeline` aggregator.
 *
 * Isolates telemetry queries from `workers/api/src/index.ts` so unit tests
 * execute the exact SQL against real SQLite without `cloudflare:workers` mocks,
 * tracks query failures (`DEGRADED_TELEMETRY`), filters KEV totals strictly to
 * `AUTHORITATIVE_VERIFIED`, and distinguishes `tier1_eligible_count`.
 */

import type { D1PreparedStatementLike } from './security';

export interface PipelineHealthEnv {
  DB: {
    prepare(sql: string): D1PreparedStatementLike;
  };
  METRICS?: unknown;
}

export async function buildPipelineHealthPayload(
  env: PipelineHealthEnv,
  nowMs = Date.now(),
) {
  const telemetryErrors: string[] = [];
  const read = async <T>(label: string, sql: string): Promise<T | null> => {
    try {
      return await env.DB.prepare(sql).first<T>();
    } catch (error) {
      telemetryErrors.push(
        `${label}:${String((error as Error)?.message || error).slice(0, 120)}`,
      );
      return null;
    }
  };

  const [cve, openssf, ioc, detection, telegram] = await Promise.all([
    read<{ last_at: string | null }>(
      'cve_ingest',
      `SELECT MAX(updated_at) AS last_at FROM vulnerabilities WHERE provenance_state = 'AUTHORITATIVE_VERIFIED'`,
    ),
    read<{ last_at: string | null; total: number }>(
      'openssf_malware_ingest',
      `SELECT MAX(published_at) AS last_at, COUNT(*) AS total FROM malware_reports WHERE source = 'openssf-osv'`,
    ),
    read<{ last_at: string | null; total: number }>(
      'ioc_ingest',
      `SELECT MAX(updated_at) AS last_at, COUNT(*) AS total FROM iocs WHERE status = 'ACTIVE'`,
    ),
    read<{ last_at: string | null; total: number }>(
      'detection_sync',
      `SELECT MAX(synced_at) AS last_at, COUNT(*) AS total FROM detection_rules`,
    ),
    read<{ dispatched_at: string | null; status: string | null }>(
      'telegram_dispatch',
      `SELECT dispatched_at, status FROM telegram_dispatches ORDER BY dispatched_at DESC LIMIT 1`,
    ),
  ]);

  const stages = {
    cve_ingest: { last_at: cve?.last_at ?? null },
    openssf_malware_ingest: {
      last_at: openssf?.last_at ?? null,
      total: Number(openssf?.total ?? 0) || 0,
    },
    ioc_ingest: {
      last_at: ioc?.last_at ?? null,
      active_total: Number(ioc?.total ?? 0) || 0,
    },
    detection_sync: {
      last_at: detection?.last_at ?? null,
      rules: Number(detection?.total ?? 0) || 0,
    },
    telegram_dispatch: {
      last_at: telegram?.dispatched_at ?? null,
      status: telegram?.status ?? null,
    },
  };

  // PHASE 17.05 — real strategic-analyst health (never the old bare `UNKNOWN`).
  // Read OUTSIDE `read()`: a database without an `ai_runs` ledger must not turn
  // the whole pipeline payload into `DEGRADED_TELEMETRY`.
  type AiRow = {
    last_success_at: string | null;
    last_error_at: string | null;
    last_error_code: string | null;
    successes_24h: number | null;
    failures_24h: number | null;
    briefs_covered_kev: number | null;
  };
  let aiRow: AiRow | null = null;
  try {
    aiRow = await env.DB.prepare(
    `SELECT
       (SELECT MAX(created_at) FROM ai_runs WHERE workflow = 'ai_strategic_cve' AND status = 'SUCCEEDED') AS last_success_at,
       (SELECT MAX(created_at) FROM ai_runs WHERE workflow = 'ai_strategic_cve' AND status = 'FAILED') AS last_error_at,
       (SELECT error_code FROM ai_runs WHERE workflow = 'ai_strategic_cve' AND status = 'FAILED' ORDER BY created_at DESC LIMIT 1) AS last_error_code,
       (SELECT COUNT(*) FROM ai_runs WHERE workflow = 'ai_strategic_cve' AND status = 'SUCCEEDED' AND created_at >= datetime('now', '-1 day')) AS successes_24h,
       (SELECT COUNT(*) FROM ai_runs WHERE workflow = 'ai_strategic_cve' AND status <> 'SUCCEEDED' AND created_at >= datetime('now', '-1 day')) AS failures_24h,
       (SELECT COUNT(*) FROM vulnerabilities WHERE is_exploited_in_wild = 1 AND COALESCE(strategic_brief_json, '') <> '') AS briefs_covered_kev`,
    ).first<AiRow>();
  } catch {
    aiRow = null;
  }
  const aiSuccesses = Number(aiRow?.successes_24h ?? 0) || 0;
  const aiFailures = Number(aiRow?.failures_24h ?? 0) || 0;
  const aiLastSuccessMs = aiRow?.last_success_at ? Date.parse(aiRow.last_success_at.replace(' ', 'T')) : NaN;
  const aiStale = !Number.isFinite(aiLastSuccessMs) || nowMs - aiLastSuccessMs > 24 * 60 * 60 * 1000;
  const aiProviderState = !aiRow
    ? 'UNKNOWN'
    : aiFailures >= 3 && (aiStale || String(aiRow.last_error_at ?? '') > String(aiRow.last_success_at ?? ''))
      ? 'FAILING'
      : aiFailures > 0 || aiStale
        ? 'DEGRADED'
        : 'HEALTHY';

  const [qualityRow, kevRow, enrichmentRow, tierRow] = await Promise.all([
    read<{ authoritative_total: number | null; latest_real_modified_at: string | null }>(
      'quality_totals',
      `SELECT COUNT(*) AS authoritative_total,
              MAX(COALESCE(NULLIF(TRIM(modified_at), ''), NULLIF(TRIM(published_at), ''))) AS latest_real_modified_at
         FROM vulnerabilities WHERE provenance_state = 'AUTHORITATIVE_VERIFIED'`,
    ),
    read<{ kev_total: number | null; kev_missing_cvss: number | null }>(
      'quality_kev',
      `SELECT COUNT(*) AS kev_total,
              SUM(CASE WHEN cvss_score IS NULL THEN 1 ELSE 0 END) AS kev_missing_cvss
         FROM vulnerabilities
        WHERE provenance_state = 'AUTHORITATIVE_VERIFIED'
          AND is_exploited_in_wild = 1`,
    ),
    read<{ total: number | null; missing_cwe: number | null; missing_versions: number | null }>(
      'quality_enrichment',
      `SELECT COUNT(*) AS total,
              SUM(CASE WHEN COALESCE(TRIM(cwe_ids_json), '', '[]') IN ('', '[]') THEN 1 ELSE 0 END) AS missing_cwe,
              SUM(CASE WHEN COALESCE(TRIM(affected_versions_json), '', '[]') IN ('', '[]')
                        AND COALESCE(TRIM(fixed_versions_json), '', '[]') IN ('', '[]') THEN 1 ELSE 0 END) AS missing_versions
         FROM vulnerabilities WHERE provenance_state = 'AUTHORITATIVE_VERIFIED'`,
    ),
    read<{ tier1: number | null; tier2: number | null }>(
      'quality_tiers',
      `SELECT SUM(CASE WHEN index_tier = 1 THEN 1 ELSE 0 END) AS tier1,
              SUM(CASE WHEN COALESCE(index_tier, 2) <> 1 THEN 1 ELSE 0 END) AS tier2
         FROM vulnerabilities WHERE provenance_state = 'AUTHORITATIVE_VERIFIED'`,
    ),
  ]);

  const authoritativeTotal = Number(qualityRow?.authoritative_total ?? 0) || 0;
  const kevTotal = Number(kevRow?.kev_total ?? 0) || 0;
  const kevMissingCvss = Number(kevRow?.kev_missing_cvss ?? 0) || 0;
  const missingCwe = Number(enrichmentRow?.missing_cwe ?? 0) || 0;
  const missingVersions = Number(enrichmentRow?.missing_versions ?? 0) || 0;
  const pct = (part: number, total: number): number =>
    total <= 0 ? 0 : Math.round((part / total) * 1000) / 10;
  const latestRealModifiedAt = qualityRow?.latest_real_modified_at ?? null;
  const staleCutoff = nowMs - 14 * 24 * 60 * 60 * 1000;
  const latestMs = latestRealModifiedAt ? Date.parse(latestRealModifiedAt) : NaN;
  const qualityStatus =
    telemetryErrors.length > 0
      ? 'DEGRADED_TELEMETRY'
      : !Number.isFinite(latestMs) || latestMs < staleCutoff
        ? 'STALE'
        : pct(kevMissingCvss, kevTotal) > 50 || pct(missingCwe, authoritativeTotal) > 50
          ? 'DEGRADED_ENRICHMENT'
          : 'HEALTHY';

  const quality = {
    authoritative_total: authoritativeTotal,
    kev_total: kevTotal,
    kev_missing_cvss: kevMissingCvss,
    kev_missing_cvss_pct: pct(kevMissingCvss, kevTotal),
    missing_cwe_pct: pct(missingCwe, authoritativeTotal),
    missing_versions_pct: pct(missingVersions, authoritativeTotal),
    tier1_eligible_count: Number(tierRow?.tier1 ?? 0) || 0,
    tier2_stub_count: Number(tierRow?.tier2 ?? 0) || 0,
    latest_real_modified_at: latestRealModifiedAt,
    quality_status: qualityStatus,
    telemetry_errors: telemetryErrors,
    observability_metrics_bound: Boolean(env.METRICS),
  };

  const timestamps = Object.values(stages).map((stage) => stage.last_at);
  const newest =
    timestamps
      .filter((value): value is string => typeof value === 'string' && value.length > 0)
      .sort()
      .pop() ?? null;

  return {
    status: 'SUCCESS',
    data: {
      healthy: Object.values(stages).every((stage) => stage.last_at !== null) && telemetryErrors.length === 0,
      last_verified_at: newest,
      generated_at: new Date(nowMs).toISOString(),
      ...stages,
      ai_strategic: {
        state: aiProviderState,
        last_success_at: aiRow?.last_success_at ?? null,
        last_error_at: aiRow?.last_error_at ?? null,
        last_error_code: aiRow?.last_error_code ?? null,
        successes_24h: aiSuccesses,
        failures_24h: aiFailures,
        briefs_covered_kev: Number(aiRow?.briefs_covered_kev ?? 0) || 0,
      },
      ai_provider_state: aiProviderState,
      quality,
    },
  };
}

export async function handlePipelineHealth(env: PipelineHealthEnv): Promise<Response> {
  const payload = await buildPipelineHealthPayload(env);
  return new Response(JSON.stringify(payload), {
    status: 200,
    headers: {
      'content-type': 'application/json',
      // PHASE 16D — a 15-minute status badge. The edge cache also holds
      // this path for PUBLIC_EDGE_CACHE_TTL_SECONDS, so repeated badge
      // reads cost zero D1 reads.
      'cache-control': 'public, max-age=900, s-maxage=900',
    },
  });
}
