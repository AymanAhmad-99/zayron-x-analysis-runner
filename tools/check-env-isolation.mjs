#!/usr/bin/env node
/**
 * ZAYRON-X — Environment Isolation Guardrail (Phase 16A).
 *
 * Prevents cross-environment binding bleed across Wrangler configs, GitHub
 * workflows, and internal worker authentication fallbacks. Zero external
 * dependencies; safe for CI and local unit tests.
 */
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const PRODUCTION_D1_NAME = 'zayron-x-db';
export const PRODUCTION_D1_ID = 'c19c8f45-801b-4034-bd76-402e5e5389b5';
export const PREVIEW_D1_NAME = 'zayron-x-preview-db';
export const PREVIEW_D1_ID = '34962f8f-abd1-4b0b-8bd7-b4eab59bd902';
export const VALIDATION_D1_NAME = 'zayron-x-malware-validation-db';
export const VALIDATION_D1_ID = '985bfcf9-9745-40d3-bd34-379ea00e4778';
export const PRODUCTION_STORAGE_BUCKET = 'zayron-x-storage';
export const VALIDATION_STORAGE_BUCKET = 'zayron-x-malware-validation-storage';

/** Strip // and /* *\/ comments from JSONC while preserving strings. */
function stripJsonComments(source) {
  let out = '';
  let inString = false;
  let inLine = false;
  let inBlock = false;
  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i];
    const next = source[i + 1];
    if (inLine) {
      if (ch === '\n') {
        inLine = false;
        out += ch;
      }
      continue;
    }
    if (inBlock) {
      if (ch === '*' && next === '/') {
        inBlock = false;
        i += 1;
      }
      continue;
    }
    if (inString) {
      out += ch;
      if (ch === '\\') {
        out += next ?? '';
        i += 1;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === '/' && next === '/') {
      inLine = true;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      inBlock = true;
      i += 1;
      continue;
    }
    out += ch;
  }
  return out;
}

/** Extract non-comment TOML lines grouped into top-level vs `[env.<name>]` sections. */
function splitTomlByEnv(source) {
  const sections = { __root__: [] };
  let currentEnv = '__root__';
  for (const rawLine of source.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const clean = trimmed.replace(/\s+#.*$/, '');
    const tableMatch = /^\[\[?([A-Za-z0-9_.-]+)\]\]?$/.exec(clean);
    if (tableMatch) {
      const tableName = tableMatch[1];
      const envMatch = /^env\.([A-Za-z0-9_-]+)(?:\.|$)/.exec(tableName);
      if (envMatch) currentEnv = envMatch[1];
      else if (tableName.startsWith('env.')) currentEnv = tableName;
      else currentEnv = '__root__';
    }
    if (!sections[currentEnv]) sections[currentEnv] = [];
    sections[currentEnv].push(clean);
  }
  const joined = {};
  for (const [k, lines] of Object.entries(sections)) {
    joined[k] = lines.join('\n');
  }
  return joined;
}

export function checkEnvIsolation(repoRoot = process.cwd()) {
  const errors = [];
  const read = (rel) => {
    const full = path.join(repoRoot, rel);
    return fs.existsSync(full) ? fs.readFileSync(full, 'utf8') : null;
  };

  // 1. Malware validation worker: strictly isolated from production D1/R2/services and cron.
  const malwareToml = read('workers/malware-validation/wrangler.toml');
  if (!malwareToml) {
    errors.push('MISSING_FILE:workers/malware-validation/wrangler.toml');
  } else {
    const malwareNoComments = Object.values(splitTomlByEnv(malwareToml)).join('\n');
    if (malwareNoComments.includes(PRODUCTION_D1_ID) || new RegExp(`"${PRODUCTION_D1_NAME}"`).test(malwareNoComments)) {
      errors.push('MALWARE_VALIDATION_BINDS_PRODUCTION_D1');
    }
    if (new RegExp(`"${PRODUCTION_STORAGE_BUCKET}"`).test(malwareNoComments)) {
      errors.push('MALWARE_VALIDATION_BINDS_PRODUCTION_R2');
    }
    if (/service\s*=\s*"zayron-x-api"/.test(malwareNoComments)) {
      errors.push('MALWARE_VALIDATION_BINDS_PRODUCTION_SERVICE_API');
    }
    const cronMatches = [...malwareNoComments.matchAll(/crons\s*=\s*\[([^\]]*)\]/g)];
    for (const match of cronMatches) {
      if (match[1].trim().length > 0) {
        errors.push(`MALWARE_VALIDATION_NONEMPTY_CRON:[${match[1].trim()}]`);
      }
    }
    const valSection = splitTomlByEnv(malwareToml).validation || '';
    if (!valSection.includes(VALIDATION_D1_ID) || !valSection.includes(VALIDATION_STORAGE_BUCKET)) {
      errors.push('MALWARE_VALIDATION_ENV_VALIDATION_MISSING_ISOLATED_BINDINGS');
    }
  }

  // 2. Malware validation GitHub workflow must target the isolated validation origin.
  const malwareWorkflow = read('.github/workflows/zayron-malware-validation.yml');
  if (!malwareWorkflow) {
    errors.push('MISSING_FILE:.github/workflows/zayron-malware-validation.yml');
  } else {
    if (malwareWorkflow.includes("'https://zayron-x-malware-validation.aabusabih.workers.dev'") ||
        malwareWorkflow.includes('"https://zayron-x-malware-validation.aabusabih.workers.dev"')) {
      errors.push('MALWARE_WORKFLOW_TARGETS_LEGACY_TOPLEVEL_ORIGIN');
    }
    if (!malwareWorkflow.includes('https://zayron-x-malware-validation-validation.aabusabih.workers.dev')) {
      errors.push('MALWARE_WORKFLOW_MISSING_VALIDATION_ORIGIN');
    }
  }

  // 3. Source-fabric must never share API production DB or shared preview DB.
  const sourceFabricToml = read('workers/source-fabric/wrangler.toml');
  if (!sourceFabricToml) {
    errors.push('MISSING_FILE:workers/source-fabric/wrangler.toml');
  } else {
    const sfJoined = Object.values(splitTomlByEnv(sourceFabricToml)).join('\n');
    if (sfJoined.includes(PRODUCTION_D1_ID) || new RegExp(`"${PRODUCTION_D1_NAME}"`).test(sfJoined)) {
      errors.push('SOURCE_FABRIC_BINDS_PRODUCTION_DB');
    }
    if (sfJoined.includes(PREVIEW_D1_ID) || new RegExp(`"${PREVIEW_D1_NAME}"`).test(sfJoined)) {
      errors.push('SOURCE_FABRIC_BINDS_SHARED_PREVIEW_DB');
    }
  }

  // 4. Source-fabric runtime must never embed hardcoded fallback bearer token.
  const sourceFabricSrc = read('workers/source-fabric/src/index.ts');
  if (sourceFabricSrc && sourceFabricSrc.includes('03697f207cf44792aaf4abf900443a77')) {
    errors.push('SOURCE_FABRIC_CONTAINS_HARDCODED_TOKEN');
  }

  // 5. All non-production named environments across every Wrangler TOML must exclude prod DB/R2/API/WAE/tail.
  const tomlPaths = [
    'wrangler.toml',
    'workers/api/wrangler.toml',
    'workers/ingest/wrangler.toml',
    'workers/mail/wrangler.toml',
    'workers/ops-tail/wrangler.toml',
    'workers/syndicate/wrangler.toml',
    'workers/source-fabric/wrangler.toml',
    'workers/telegram-collector-do/wrangler.toml',
    'workers/telegram-collector-do/wrangler.preview.toml',
  ];
  for (const rel of tomlPaths) {
    const content = read(rel);
    if (!content) continue;
    const sections = splitTomlByEnv(content);
    for (const envName of ['preview', 'staging', 'validation']) {
      const body = sections[envName];
      if (!body) continue;
      if (body.includes(PRODUCTION_D1_ID) || new RegExp(`"${PRODUCTION_D1_NAME}"`).test(body)) {
        errors.push(`NON_PROD_ENV_BINDS_PROD_D1:${rel}#env.${envName}`);
      }
      if (new RegExp(`"${PRODUCTION_STORAGE_BUCKET}"`).test(body)) {
        errors.push(`NON_PROD_ENV_BINDS_PROD_R2:${rel}#env.${envName}`);
      }
      if (/service\s*=\s*"zayron-x-api"/.test(body)) {
        errors.push(`NON_PROD_ENV_BINDS_PROD_API_SERVICE:${rel}#env.${envName}`);
      }
      if (/dataset\s*=\s*"zayron_pipeline_metrics"/.test(body)) {
        errors.push(`NON_PROD_ENV_BINDS_PROD_WAE_DATASET:${rel}#env.${envName}`);
      }
      if (/service\s*=\s*"zayron-x-ops-tail"/.test(body)) {
        errors.push(`NON_PROD_ENV_BINDS_PROD_TAIL_CONSUMER:${rel}#env.${envName}`);
      }
    }
    if (rel.endsWith('.preview.toml')) {
      const rootBody = sections.__root__ || '';
      if (rootBody.includes(PRODUCTION_D1_ID) || new RegExp(`"${PRODUCTION_D1_NAME}"`).test(rootBody)) {
        errors.push(`PREVIEW_TOML_BINDS_PROD_D1:${rel}`);
      }
      if (/dataset\s*=\s*"zayron_pipeline_metrics"/.test(rootBody)) {
        errors.push(`PREVIEW_TOML_BINDS_PROD_WAE_DATASET:${rel}`);
      }
      if (/service\s*=\s*"zayron-x-ops-tail"/.test(rootBody)) {
        errors.push(`PREVIEW_TOML_BINDS_PROD_TAIL_CONSUMER:${rel}`);
      }
    }
  }

  // 5b. Ops-tail receiver must define an isolated preview worker environment.
  const opsTailToml = read('workers/ops-tail/wrangler.toml');
  if (!opsTailToml) {
    errors.push('MISSING_FILE:workers/ops-tail/wrangler.toml');
  } else {
    const opsSections = splitTomlByEnv(opsTailToml);
    const previewBody = opsSections.preview || '';
    if (!/name\s*=\s*"zayron-x-ops-tail-preview"/.test(previewBody)) {
      errors.push('OPS_TAIL_PREVIEW_MISSING_ISOLATED_NAME');
    }
  }

  // 6. apps/web/wrangler.jsonc top-level preview defaults must not carry production worker name or production API binding.
  const webJsonc = read('apps/web/wrangler.jsonc');
  if (!webJsonc) {
    errors.push('MISSING_FILE:apps/web/wrangler.jsonc');
  } else {
    const web = JSON.parse(stripJsonComments(webJsonc));
    if (web?.vars?.ENVIRONMENT !== 'production') {
      if (web?.name === 'zayron-x-web') {
        errors.push('WEB_TOPLEVEL_PREVIEW_USES_PRODUCTION_WORKER_NAME');
      }
      const services = Array.isArray(web?.services) ? web.services : [];
      if (services.some((s) => s?.service === 'zayron-x-api')) {
        errors.push('WEB_TOPLEVEL_PREVIEW_BINDS_PRODUCTION_API');
      }
    }
    if (web?.env?.production?.name !== 'zayron-x-web') {
      errors.push('WEB_PRODUCTION_ENV_NAME_MISMATCH');
    }
    const prodServices = Array.isArray(web?.env?.production?.services) ? web.env.production.services : [];
    if (!prodServices.some((s) => s?.binding === 'API' && s?.service === 'zayron-x-api')) {
      errors.push('WEB_PRODUCTION_ENV_MISSING_PRODUCTION_API_BINDING');
    }
  }

  return { ok: errors.length === 0, errors };
}

const isEntrypoint =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  const result = checkEnvIsolation(process.cwd());
  if (!result.ok) {
    console.error(`[check:env-isolation] FAIL (${result.errors.length} violation(s)):`);
    for (const err of result.errors) console.error(`  - ${err}`);
    process.exit(1);
  }
  console.log('[check:env-isolation] PASS: all Wrangler configs and workflow targets are environment-isolated.');
}
