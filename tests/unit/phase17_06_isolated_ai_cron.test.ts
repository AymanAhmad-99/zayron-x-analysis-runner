// PHASE 17.06 — Regression tests for the isolated AI analyst cron (`50 */2 * * *`).
//
// Verifies against real SQLite + `ingestHandlers.scheduled()`:
//   1. Local subrequest-budget aborts (`Too many subrequests`) never consume
//      the daily 150-call AI Neuron budget and cannot lock out `:50` ticks.
//   2. Trigger `cron: "50 */2 * * *"` enters the isolated strategic analyst pass
//      even on jittered wall clocks, skips feed fetches, persists grounded
//      briefs, and writes terminal `SUCCEEDED` / `FAILED` rows to `ai_runs`.
//   3. `workers/ingest/wrangler.toml` registers `"50 */2 * * *"` in top-level
//      production `[triggers]`.
import { describe, expect, test, mock } from "bun:test";
import { Database } from "bun:sqlite";
import { readFileSync } from "node:fs";

mock.module("cloudflare:workers", () => ({
  WorkerEntrypoint: class WorkerEntrypoint {
    ctx: any;
    env: any;
    constructor(ctx: any, env: any) {
      this.ctx = ctx;
      this.env = env;
    }
  },
}));

const { ingestHandlers } = await import("../../workers/ingest/src/index");
const {
  countStrategicRunsToday,
  STRATEGIC_ANALYST_CRON,
  STRATEGIC_ISOLATED_BATCH,
  STRATEGIC_WORKFLOW,
  isStrategicAnalystTrigger,
} = await import("../../workers/ingest/src/strategicCveAnalysis");
const { MAX_DAILY_AI_CVE_ANALYSES } = await import(
  "../../packages/intelligence/src/vulnerability/strategicAssessment"
);

function buildDb() {
  const db = new Database(":memory:");
  db.exec(`
    CREATE TABLE ai_runs (
      id TEXT PRIMARY KEY,
      workflow TEXT NOT NULL,
      model_id TEXT NOT NULL,
      prompt_tokens INTEGER,
      completion_tokens INTEGER,
      cost_estimated_usd REAL,
      duration_ms INTEGER,
      status TEXT NOT NULL,
      created_at TEXT NOT NULL,
      prompt_version TEXT,
      error_code TEXT,
      input_hash TEXT,
      retrieved_event_ids TEXT
    );
    CREATE TABLE vulnerabilities (
      id TEXT PRIMARY KEY,
      cve_id TEXT NOT NULL,
      title TEXT NOT NULL DEFAULT 'Test CVE',
      description TEXT,
      severity TEXT NOT NULL DEFAULT 'CRITICAL',
      cvss_score REAL,
      cvss_vector TEXT,
      epss_score REAL,
      epss_percentile REAL,
      is_exploited_in_wild INTEGER NOT NULL DEFAULT 0,
      affected_vendor TEXT,
      affected_product TEXT,
      patch_url TEXT,
      kev_due_date TEXT,
      affected_versions_json TEXT NOT NULL DEFAULT '[]',
      fixed_versions_json TEXT NOT NULL DEFAULT '[]',
      cwe_ids_json TEXT DEFAULT '[]',
      references_json TEXT DEFAULT '[]',
      vuln_status TEXT,
      cvss_source_provider TEXT,
      cvss_source_type TEXT,
      ssvc_json TEXT,
      public_poc_status TEXT,
      poc_validation TEXT,
      in_the_wild_exploitation TEXT,
      modified_at TEXT,
      published_at TEXT,
      updated_at TEXT,
      provenance_state TEXT NOT NULL DEFAULT 'AUTHORITATIVE_VERIFIED',
      strategic_brief_json TEXT,
      strategic_brief_version TEXT,
      strategic_brief_generated_at TEXT,
      has_poc INTEGER NOT NULL DEFAULT 0,
      has_detection_rule INTEGER NOT NULL DEFAULT 0,
      has_news_link INTEGER NOT NULL DEFAULT 0,
      index_tier INTEGER NOT NULL DEFAULT 2
    );
  `);
  return db;
}

function sqliteD1(db: Database) {
  const stmt = (sql: string, params: unknown[] = []) => ({
    bind(...next: unknown[]) {
      return stmt(sql, next);
    },
    async first<T = unknown>() {
      return (db.prepare(sql).get(...params) as T | undefined) ?? null;
    },
    async all<T = unknown>() {
      return { results: db.prepare(sql).all(...params) as T[] };
    },
    async run() {
      db.prepare(sql).run(...params);
      return { success: true, meta: {} };
    },
  });
  return {
    prepare: (sql: string) => stmt(sql),
  };
}

const VALID_BRIEF = {
  executive_bluf:
    "CVE-2026-99001 is an actively exploited remote code execution flaw in Vendor Edge Gateway requiring urgent patching.",
  exploitation_mechanics: {
    attack_path:
      "An unauthenticated HTTP request triggers memory corruption in the gateway parser, yielding remote code execution.",
    preconditions: ["Exposed management endpoint"],
    blast_radius: "Full appliance takeover across exposed edge gateways.",
    public_exploitation: "CONFIRMED_KEV",
  },
  operational_prioritization: {
    rationale: "CVSS 9.8 with CISA KEV confirmation puts CVE-2026-99001 in the immediate remediation tier.",
    remediation_sla: "72 hours",
    priority: "P0",
  },
  defender_playbook: {
    immediate_actions: ["Restrict management access and deploy fix 2.4.1."],
    upgrade_targets: [{ branch: "2.x", target: "2.4.1" }],
    detection_focus: ["Unexpected worker process spawns on gateway hosts"],
  },
};

describe("PHASE 17.06 — isolated 50 */2 * * * AI analyst cron hotfix", () => {
  test("wrangler.toml production [triggers] explicitly registers 50 */2 * * * and safe batch cap", () => {
    const toml = readFileSync("workers/ingest/wrangler.toml", "utf8");
    const prodTriggers = toml.slice(toml.lastIndexOf("[triggers]"), toml.indexOf("[observability]"));
    expect(prodTriggers).toContain('crons = ["0,20,40 * * * *", "50 */2 * * *"]');
    expect(STRATEGIC_ANALYST_CRON).toBe("50 */2 * * *");
    expect(STRATEGIC_ISOLATED_BATCH).toBe(3);
  });

  test("local Too many subrequests aborts do not exhaust the daily AI Neuron cap", async () => {
    const db = buildDb();
    const today = new Date().toISOString().slice(0, 10);
    const ins = db.prepare(
      `INSERT INTO ai_runs (id, workflow, model_id, duration_ms, status, created_at, prompt_version, error_code)
       VALUES (?, ?, '@cf/google/gemma-4-26b-a4b-it', 0, 'FAILED', ?, 'ai_analyst_assessment.v4', ?)`,
    );
    for (let i = 0; i < MAX_DAILY_AI_CVE_ANALYSES; i += 1) {
      ins.run(
        `run_old_${i}`,
        STRATEGIC_WORKFLOW,
        `${today} 00:00:48`,
        "PRIMARY:WORKERS_AI_ERROR:Too many subrequests by single Worker invocation",
      );
    }

    const counted = await countStrategicRunsToday({ DB: sqliteD1(db) });
    expect(counted).toBe(0);
  });

  test("scheduled() with cron 50 */2 * * * runs in-worker even off-minute, skips feeds, and records SUCCEEDED", async () => {
    const db = buildDb();
    const today = new Date().toISOString().slice(0, 10);
    const ins = db.prepare(
      `INSERT INTO ai_runs (id, workflow, model_id, duration_ms, status, created_at, prompt_version, error_code)
       VALUES (?, ?, '@cf/google/gemma-4-26b-a4b-it', 0, 'FAILED', ?, 'ai_analyst_assessment.v4', ?)`,
    );
    // Reproduce exact production condition: 150 pre-isolation local-subrequest FAILED rows earlier today.
    for (let i = 0; i < MAX_DAILY_AI_CVE_ANALYSES; i += 1) {
      ins.run(
        `run_pre_${i}`,
        STRATEGIC_WORKFLOW,
        `${today} 00:00:48`,
        "PRIMARY:WORKERS_AI_ERROR:Too many subrequests by single Worker invocation",
      );
    }

    db.prepare(
      `INSERT INTO vulnerabilities (
         id, cve_id, title, description, severity, cvss_score, epss_score, is_exploited_in_wild,
         affected_vendor, affected_product, fixed_versions_json, cwe_ids_json, provenance_state
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      "vuln_1",
      "CVE-2026-99001",
      "Vendor Edge Gateway RCE",
      "Unauthenticated remote code execution in Vendor Edge Gateway.",
      "CRITICAL",
      9.8,
      0.92,
      1,
      "Vendor",
      "Edge Gateway",
      '["2.4.1"]',
      '["CWE-119"]',
      "AUTHORITATIVE_VERIFIED",
    );

    const originalFetch = globalThis.fetch;
    let externalFetchCalls = 0;
    globalThis.fetch = (async () => {
      externalFetchCalls += 1;
      throw new Error("Feed fetches must NOT run inside the isolated :50 strategic pass");
    }) as unknown as typeof fetch;

    const aiCalls: string[] = [];
    const env: any = {
      ENVIRONMENT: "production",
      LEGACY_FREEZE: "true",
      AUTHORITATIVE_CVE_CRON_ENABLED: "true",
      DB: sqliteD1(db),
      AI: {
        async run(model: string) {
          aiCalls.push(model);
          return { response: JSON.stringify(VALID_BRIEF), usage: { prompt_tokens: 400, completion_tokens: 200 } };
        },
      },
      // Simulate stale service binding that would fail if accidentally preferred over updated in-worker engine.
      STRATEGIC_ANALYST: {
        async analyze() {
          throw new Error("STALE_RPC_SHOULD_NOT_BE_CALLED");
        },
      },
    };

    try {
      // Simulate Cloudflare delivering trigger 1 second early (18:49:59Z) — controller.cron still matches.
      const controller = {
        cron: "50 */2 * * *",
        scheduledTime: Date.parse("2026-11-30T18:49:59Z"),
        noRetry: () => {},
      } as unknown as ScheduledController;

      expect(isStrategicAnalystTrigger(controller, new Date("2026-11-30T18:49:59Z"))).toBe(true);
      await ingestHandlers.scheduled(controller, env);
    } finally {
      globalThis.fetch = originalFetch;
    }

    expect(externalFetchCalls).toBe(0);
    expect(aiCalls.length).toBe(1);

    const vulnRow = db
      .prepare("SELECT strategic_brief_version, strategic_brief_json, index_tier FROM vulnerabilities WHERE cve_id = ?")
      .get("CVE-2026-99001") as { strategic_brief_version: string; strategic_brief_json: string; index_tier: number };
    expect(vulnRow.strategic_brief_version).toBe("ai_analyst_assessment.v4");
    expect(JSON.parse(vulnRow.strategic_brief_json).executive_bluf).toContain("CVE-2026-99001");
    expect(vulnRow.index_tier).toBe(1);

    const runRows = db
      .prepare("SELECT status, model_id, prompt_tokens FROM ai_runs WHERE status = 'SUCCEEDED'")
      .all() as Array<{ status: string; model_id: string; prompt_tokens: number }>;
    expect(runRows.length).toBe(1);
    expect(runRows[0].prompt_tokens).toBe(400);
  });

  test("scheduled() 50 */2 * * * always logs FAILED to ai_runs when AI execution fails", async () => {
    const db = buildDb();
    db.prepare(
      `INSERT INTO vulnerabilities (
         id, cve_id, title, description, severity, cvss_score, epss_score, is_exploited_in_wild,
         affected_vendor, provenance_state
       ) VALUES ('v2', 'CVE-2026-99002', 'Failing case', 'Verified flaw.', 'CRITICAL', 9.0, 0.5, 1, 'Cisco', 'AUTHORITATIVE_VERIFIED')`,
    ).run();

    const env: any = {
      ENVIRONMENT: "production",
      LEGACY_FREEZE: "true",
      AUTHORITATIVE_CVE_CRON_ENABLED: "true",
      DB: sqliteD1(db),
      AI: {
        async run() {
          throw new Error("UPSTREAM_503_UNAVAILABLE");
        },
      },
    };

    const controller = { cron: "50 */2 * * *", scheduledTime: Date.now() } as unknown as ScheduledController;
    await ingestHandlers.scheduled(controller, env);

    const failed = db
      .prepare("SELECT status, error_code FROM ai_runs WHERE workflow = ?")
      .all(STRATEGIC_WORKFLOW) as Array<{ status: string; error_code: string }>;
    expect(failed.length).toBe(1);
    expect(failed[0].status).toBe("FAILED");
    expect(failed[0].error_code).toContain("UPSTREAM_503_UNAVAILABLE");
  });
});
