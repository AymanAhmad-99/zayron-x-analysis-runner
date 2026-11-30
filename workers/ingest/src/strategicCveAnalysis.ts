/**
 * Phase 4A — the authoritative pulse uses ONE strategic engine, wherever the
 * provider binding lives.
 *
 * `workers/api` owns the Workers AI binding (Phase 4A.2: `@cf/google/gemma-4-26b-a4b-it`
 * primary, `@cf/ibm-granite/granite-4.0-h-micro` fallback) and exposes the pass through a
 * service-binding entrypoint, so the ingest cron prefers that binding when it exists. When
 * it is absent the engine runs in-worker, which works because ingest also holds `env.AI`;
 * only a worker with NO provider binding reports the documented clean
 * `MISSING_CREDENTIAL` skip, and the deterministic advisories are unaffected.
 */
import {
  CLOUDFLARE_STRATEGIC_MODEL,
  hasStrategicProvider,
  recordStrategicRun,
  runStrategicCveAnalysis as runInWorker,
  type StrategicEnv,
  type StrategicSummary,
} from '../../../packages/intelligence/src/vulnerability/strategicRunner';

export {
  STRATEGIC_WORKFLOW,
  STRATEGIC_SELECTION_SQL,
  GEMINI_STRATEGIC_MODEL,
  CLOUDFLARE_STRATEGIC_MODEL,
  countStrategicRunsToday,
  recordStrategicRun,
  runStrategicCveAnalysis,
} from '../../../packages/intelligence/src/vulnerability/strategicRunner';
export type { StrategicEnv, StrategicSummary } from '../../../packages/intelligence/src/vulnerability/strategicRunner';

/**
 * PHASE 17.05 / 17.06 — dedicated strategic-analyst invocation.
 *
 * The analyst owns the `"50 *\/2 * * *"` cron trigger and runs a small batch
 * directly inside the cron invocation (`STRATEGIC_ISOLATED_BATCH = 3`) so even
 * worst-case fallback + repair retries remain well below Worker subrequest limits.
 */
export const STRATEGIC_ANALYST_CRON = '50 */2 * * *';
export const STRATEGIC_ISOLATED_BATCH = 3;

/** `:50` of every second hour — used by no other pass. */
export function isStrategicAnalystSlot(when: Date = new Date()): boolean {
  return when.getUTCMinutes() === 50 && when.getUTCHours() % 2 === 0;
}

/**
 * Match the isolated AI analyst trigger reliably via `controller.cron` OR
 * `controller.scheduledTime` OR wall-clock `:50` slot so cron delivery jitter
 * never causes the pass to fall through silently.
 */
export function isStrategicAnalystTrigger(
  controller?: { cron?: string; scheduledTime?: number } | null,
  now: Date = new Date(),
): boolean {
  if (controller?.cron === STRATEGIC_ANALYST_CRON) return true;
  if (typeof controller?.scheduledTime === 'number' && Number.isFinite(controller.scheduledTime)) {
    if (isStrategicAnalystSlot(new Date(controller.scheduledTime))) return true;
  }
  return isStrategicAnalystSlot(now);
}

export interface StrategicDispatcherEnv extends StrategicEnv {
  /** Preview-only internal RPC into the API worker's strategic engine. */
  STRATEGIC_ANALYST?: { analyze(input: { limit?: number; cveIds?: string[] }): Promise<StrategicSummary> };
}

/**
 * Prefer in-worker execution when explicitly requested for the isolated cron
 * (and `env.AI` / fallback provider is present locally); otherwise use RPC first.
 */
export async function runStrategicPass(
  env: StrategicDispatcherEnv,
  options: { limit?: number; fetchFn?: typeof fetch; cveIds?: string[]; inWorker?: boolean } = {},
): Promise<StrategicSummary> {
  if (options.inWorker && hasStrategicProvider(env)) {
    return runInWorker(env, options);
  }
  if (env.STRATEGIC_ANALYST && typeof env.STRATEGIC_ANALYST.analyze === 'function') {
    try {
      return await env.STRATEGIC_ANALYST.analyze({ limit: options.limit, cveIds: options.cveIds });
    } catch (error) {
      console.error(JSON.stringify({
        type: 'STRATEGIC_ANALYST_RPC_FAILED',
        error: String((error as Error)?.message || error).slice(0, 200),
      }));
      // Fail soft into the in-worker engine; a missing key there is a clean skip.
    }
  }
  return runInWorker(env, options);
}

/** Fail-closed audit logger if an isolated scheduled invocation throws uncaught. */
export async function recordIsolatedStrategicFailure(
  env: StrategicEnv,
  error: unknown,
): Promise<void> {
  const code = `ISOLATED_CRON_EXCEPTION:${String((error as Error)?.message || error).slice(0, 180)}`;
  await recordStrategicRun(env, 'BATCH', CLOUDFLARE_STRATEGIC_MODEL, 0, 'FAILED', code);
}
