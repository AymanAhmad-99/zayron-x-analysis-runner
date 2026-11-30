/**
 * Phase 4A — SELECTIVE UNFREEZE of the authoritative CVE pulse.
 *
 * `LEGACY_FREEZE="true"` is the production kill-switch for the LEGACY surface:
 * Telegram narrative ingestion, queue promotion, CISA/MSRC enqueues, the AI
 * smoke test and every mutation route. It is NOT a statement that
 * authoritative facts are untrusted — but until Phase 4A it also stopped
 * `scheduled()`, so the authoritative NVD + CISA KEV + FIRST EPSS corpus froze
 * at whatever the operator last seeded.
 *
 * `AUTHORITATIVE_CVE_CRON_ENABLED="true"` opens EXACTLY ONE path:
 * {@link runAuthoritativePulse}. The legacy paths stay closed for every value
 * of both flags, because `ingestHandlers.scheduled` returns immediately after
 * this pass while the freeze is active. Nothing here publishes outbound, reads
 * Telegram, or calls the collector.
 */
import { runAuthoritativeVulnIngest } from './authoritativeVulnIngest';
import { runCtiEnrichmentPass, type CtiEnrichmentSummary } from './ctiEnrichment';
import { buildIndexNowUrls, pingIndexNow, pingWebSub } from './newsIngest';
import { runStrategicPass, type StrategicSummary } from './strategicCveAnalysis';

export const AUTHORITATIVE_CRON_FLAG = 'AUTHORITATIVE_CVE_CRON_ENABLED';

/** Bounded per-run window: a 2-day lookback keeps reruns idempotent and cheap. */
export const AUTHORITATIVE_PULSE_LIMITS = { limit: 25, days: 2 } as const;

export interface PulseEnv {
  DB: any;
  NVD_API_KEY?: string;
  GEMINI_API_KEY?: string;
  GEMINI_MODEL?: string;
  ENVIRONMENT?: string;
  INDEXNOW_KEY?: string;
  STRATEGIC_ANALYST?: { analyze(input: { limit?: number }): Promise<StrategicSummary> };
  /** PHASE 17.05 — bounded missing-CVSS fan-out for newly ingested rows. */
  VULN_ENRICH_QUEUE?: { send(message: { cve_id: string }): Promise<void> };
  [key: string]: unknown;
}

export interface PulseSummary {
  trigger: string;
  started_at: string;
  duration_ms: number;
  fetched: number;
  upserted: number;
  epss_matched: number;
  kev_matched: number;
  /** CVE ids persisted by this pass (the enrichment input set). */
  cves: string[];
  /** Phase 5A — keyless CVE.org + OSV.dev enrichment of the ingested batch. */
  enrichment: CtiEnrichmentSummary | null;
  strategic: StrategicSummary | null;
  errors: string[];
}

/** An explicit, auditable flag — never inferred from ENVIRONMENT. */
export function authoritativeCronEnabled(env: { [AUTHORITATIVE_CRON_FLAG]?: string }): boolean {
  return env?.[AUTHORITATIVE_CRON_FLAG] === 'true';
}

/**
 * One bounded authoritative pass: verified facts in, then the budgeted
 * strategic-brief layer. Both halves are independently fallible, so a failure
 * is reported instead of taking the other half down.
 */
export async function runAuthoritativePulse(
  env: PulseEnv,
  options: { trigger?: string; limit?: number; days?: number; strategicLimit?: number; fetchFn?: typeof fetch } = {},
): Promise<PulseSummary> {
  const startedAt = new Date().toISOString();
  const started = Date.now();
  const summary: PulseSummary = {
    trigger: options.trigger || 'scheduled',
    started_at: startedAt,
    duration_ms: 0,
    fetched: 0,
    upserted: 0,
    epss_matched: 0,
    kev_matched: 0,
    cves: [],
    enrichment: null,
    strategic: null,
    errors: [],
  };

  try {
    const ingest = await runAuthoritativeVulnIngest(env as any, {
      limit: options.limit ?? AUTHORITATIVE_PULSE_LIMITS.limit,
      days: options.days ?? AUTHORITATIVE_PULSE_LIMITS.days,
      fetchFn: options.fetchFn,
    });
    summary.fetched = ingest.nvd_records;
    summary.upserted = ingest.persisted;
    summary.epss_matched = ingest.epss_matched;
    summary.kev_matched = ingest.kev_matched;
    summary.cves = [...ingest.cves];
    summary.errors.push(...ingest.errors);
  } catch (error) {
    summary.errors.push(`INGEST_FAILED:${String((error as Error)?.message || error).slice(0, 160)}`);
  }

  // Phase 5A — enrich BEFORE briefing. The strategic pass must read the CWE,
  // SSVC, provider attribution and distro/package matrix that the keyless
  // authorities publish; briefing first would freeze the pre-enrichment facts
  // into the prompt for a whole day.
  if (summary.cves.length > 0) {
    try {
      summary.enrichment = await runCtiEnrichmentPass(env as any, summary.cves, { fetchFn: options.fetchFn });
      summary.errors.push(...summary.enrichment.errors);
    } catch (error) {
      summary.errors.push(`ENRICHMENT_FAILED:${String((error as Error)?.message || error).slice(0, 160)}`);
    }
  }

  try {
    // PHASE 17.05 — the strategic engine now owns its own `:50` invocation.
    // Running it here as well was the proven cause of `Too many subrequests by
    // single Worker invocation` (feed fetches had already spent the budget). It
    // runs here ONLY when an operator explicitly asks for it.
    if (typeof options.strategicLimit === 'number' && options.strategicLimit > 0) {
      summary.strategic = await runStrategicPass(env, {
        limit: options.strategicLimit,
        fetchFn: options.fetchFn,
      });
    }
  } catch (error) {
    summary.errors.push(`STRATEGIC_FAILED:${String((error as Error)?.message || error).slice(0, 160)}`);
  }

  // PHASE 17.05 — enqueue newly ingested rows that still lack a CVSS score or a
  // CWE onto the bounded enrichment queue, so page-1 price rows stop rendering
  // `Pending CVSS` forever. Bounded (10) and never fatal.
  if (env.VULN_ENRICH_QUEUE && summary.cves.length > 0) {
    try {
      const placeholders = summary.cves.map(() => '?').join(',');
      const rows = await env.DB.prepare(
        `SELECT cve_id FROM vulnerabilities
          WHERE cve_id IN (${placeholders})
            AND (cvss_score IS NULL OR COALESCE(TRIM(cwe_ids_json), '', '[]') IN ('', '[]'))
          LIMIT 10`,
      ).bind(...summary.cves).all();
      const targets = (((rows as { results?: Array<{ cve_id?: string }> }).results) ?? [])
        .map((row) => String(row.cve_id || ''))
        .filter(Boolean);
      for (const cveId of targets) await env.VULN_ENRICH_QUEUE.send({ cve_id: cveId });
      if (targets.length > 0) {
        console.log(JSON.stringify({ type: 'VULN_ENRICH_ENQUEUED', count: targets.length }));
      }
    } catch (error) {
      summary.errors.push(`ENRICH_ENQUEUE_FAILED:${String((error as Error)?.message || error).slice(0, 160)}`);
    }
  }

  if (env.INDEXNOW_KEY && summary.cves.length > 0) {
    await pingIndexNow(
      buildIndexNowUrls({ cveIds: summary.cves, includeExploitsHub: summary.kev_matched > 0 }),
      env.INDEXNOW_KEY,
      { fetchImpl: options.fetchFn },
    ).catch(() => undefined);
    await pingWebSub('https://zayron-x.co/news/rss.xml', { fetchImpl: options.fetchFn }).catch(() => undefined);
  }

  summary.duration_ms = Date.now() - started;
  return summary;
}
