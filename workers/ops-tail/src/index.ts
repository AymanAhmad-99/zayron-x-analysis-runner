/**
 * PHASE 16D — ELK-lite ops tail worker.
 *
 * Receives `TraceItem`s from any worker that lists this worker under
 * `tail_consumers`. It filters ONLY what an operator must see:
 *   - an invocation whose outcome is not `ok`,
 *   - an uncaught exception,
 *   - a structured log at `level: "error"`.
 *
 * It binds ZERO production storage. Burst alerts are deduplicated in isolate
 * memory, and a missing Telegram token / webhook is a clean no-op (never a
 * retry storm). Delivery is bounded by a 3s timeout.
 */

export interface TailLog {
  level?: string;
  message?: string | string[];
  timestamp?: number;
}

export interface TailItem {
  scriptName?: string;
  outcome?: string;
  eventTimestamp?: number;
  logs?: TailLog[];
  exceptions?: Array<{ name?: string; message?: string }>;
  event?: { request?: { url?: string; method?: string } };
}

export interface OpsAlert {
  key: string;
  reason: "OUTCOME" | "EXCEPTION" | "ERROR_LOG";
  script: string;
  outcome: string;
  at: number;
  detail: string;
  url?: string;
}

const MAX_ALERTS_PER_BATCH = 5;
const DEDUPE_TTL_MS = 5 * 60_000;
const DEDUPE_MAX_ENTRIES = 200;

function text(value: unknown, max = 300): string {
  const out = String(value ?? "").replace(/\s+/g, " ").trim();
  return out.length <= max ? out : `${out.slice(0, max)}…`;
}

function firstErrorLog(logs: TailLog[]): string {
  for (const log of logs) {
    const level = String(log?.level ?? "").toLowerCase();
    if (level !== "error") continue;
    const message = Array.isArray(log.message) ? log.message.join(" ") : log.message;
    if (message) return text(message);
  }
  return "";
}

/** Pure classifier: what (if anything) an operator must be told about. */
export function classifyTailItem(item: TailItem): OpsAlert | null {
  if (!item || typeof item !== "object") return null;
  const script = text(item.scriptName || "unknown-worker", 80);
  const outcome = text(item.outcome || "unknown", 40).toLowerCase();
  const at = Number(item.eventTimestamp) || Date.now();
  const url = item.event?.request?.url || undefined;

  const exception = Array.isArray(item.exceptions) && item.exceptions.length > 0
    ? item.exceptions[0]
    : null;
  const errorLog = firstErrorLog(Array.isArray(item.logs) ? item.logs : []);

  if (exception) {
    return {
      key: `${script}:exception:${text(exception.name || exception.message, 120)}`,
      reason: "EXCEPTION",
      script,
      outcome,
      at,
      detail: text(`${exception.name || "Error"}: ${exception.message || "uncaught exception"}`),
      url,
    };
  }
  if (outcome && outcome !== "ok") {
    return {
      key: `${script}:outcome:${outcome}`,
      reason: "OUTCOME",
      script,
      outcome,
      at,
      detail: `invocation outcome ${outcome}`,
      url,
    };
  }
  if (errorLog) {
    return {
      key: `${script}:log:${errorLog.slice(0, 120)}`,
      reason: "ERROR_LOG",
      script,
      outcome: outcome || "ok",
      at,
      detail: errorLog,
      url,
    };
  }
  return null;
}

/** Bounded in-isolate burst dedupe (a cron loop must not page 200 times). */
export function createAlertDedupe(ttlMs = DEDUPE_TTL_MS, maxEntries = DEDUPE_MAX_ENTRIES) {
  const seen = new Map<string, number>();
  return {
    shouldEmit(key: string, now = Date.now()): boolean {
      const previous = seen.get(key);
      if (previous !== undefined && now - previous < ttlMs) return false;
      seen.set(key, now);
      if (seen.size > maxEntries) {
        const oldest = seen.keys().next().value;
        if (oldest !== undefined) seen.delete(oldest);
      }
      return true;
    },
    size(): number {
      return seen.size;
    },
  };
}

const dedupe = createAlertDedupe();

export function selectAlerts(events: TailItem[], now = Date.now()): OpsAlert[] {
  const alerts: OpsAlert[] = [];
  for (const event of Array.isArray(events) ? events : []) {
    const alert = classifyTailItem(event);
    if (!alert) continue;
    if (!dedupe.shouldEmit(alert.key, now)) continue;
    alerts.push(alert);
    if (alerts.length >= MAX_ALERTS_PER_BATCH) break;
  }
  return alerts;
}

export function formatAlert(alert: OpsAlert): string {
  return [
    `ZAYRON-X ops alert · ${alert.reason}`,
    `worker: ${alert.script}`,
    `outcome: ${alert.outcome}`,
    alert.url ? `url: ${alert.url}` : null,
    `detail: ${alert.detail}`,
    `at: ${new Date(alert.at).toISOString()}`,
  ]
    .filter(Boolean)
    .join("\n")
    .slice(0, 3200);
}

export interface OpsTailEnv {
  OPS_TELEGRAM_BOT_TOKEN?: string;
  OPS_TELEGRAM_CHAT_ID?: string;
  OPS_WEBHOOK_URL?: string;
}

/** Deliver one alert. Unconfigured = no-op; a delivery failure never retries. */
export async function deliverAlert(
  env: OpsTailEnv,
  alert: OpsAlert,
  fetchFn: typeof fetch = fetch,
): Promise<boolean> {
  const message = formatAlert(alert);
  const token = String(env?.OPS_TELEGRAM_BOT_TOKEN ?? "").trim();
  const chat = String(env?.OPS_TELEGRAM_CHAT_ID ?? "").trim();
  const webhook = String(env?.OPS_WEBHOOK_URL ?? "").trim();
  try {
    if (token && chat) {
      const response = await fetchFn(`https://api.telegram.org/bot${token}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: chat, text: message, disable_web_page_preview: true }),
        signal: AbortSignal.timeout(3000),
      });
      return response.ok;
    }
    if (webhook && /^https:\/\//i.test(webhook)) {
      const response = await fetchFn(webhook, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: message, alert }),
        signal: AbortSignal.timeout(3000),
      });
      return response.ok;
    }
  } catch {
    return false;
  }
  return false;
}

export default {
  async tail(events: TailItem[], env: OpsTailEnv): Promise<void> {
    const alerts = selectAlerts(events);
    if (alerts.length === 0) return;
    await Promise.all(alerts.map((alert) => deliverAlert(env, alert)));
  },
};
