/**
 * PHASE 0.2 — catalog polish contracts.
 *
 * 1. No intelligence catalog table renders a `<caption>` above its column
 *    headers; the accessible name lives on the `<table>` via `aria-label`.
 * 2. `/api/v1/vulnerabilities` defaults to `latest` (newest publication first),
 *    and `sort=triage` orders KEV rows by KEV addition date.
 * 3. The vulnerabilities table shows CVSS and EPSS instead of the empty
 *    CONFIDENCE and duplicate STATE columns.
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_VULNERABILITY_SORT,
  resolveVulnerabilitySortMode,
  VULNERABILITY_SORT_ORDER_BY,
  vulnerabilityListOrderBy,
} from '../../workers/api/src/vulnerabilityRead';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const read = (path: string) => readFileSync(resolve(root, path), 'utf8');

/** The catalog surfaces this phase covers. */
const CATALOG_FILES = [
  'apps/web/app/components/VulnerabilityList.tsx',
  'apps/web/app/components/ExploitRadar.tsx',
  'apps/web/app/components/MalwareList.tsx',
  'apps/web/app/components/ThreatActorGraph.tsx',
  'apps/web/app/components/CampaignGraph.tsx',
  'apps/web/app/components/IocWorkbench.tsx',
  'apps/web/app/intelligence/vulnerabilities/page.tsx',
  'apps/web/app/intelligence/exploits/page.tsx',
  'apps/web/app/intelligence/malware/page.tsx',
  'apps/web/app/intelligence/threat-actors/page.tsx',
  'apps/web/app/intelligence/campaigns/page.tsx',
  'apps/web/app/intelligence/iocs/page.tsx',
  'apps/web/app/news/page.tsx',
];

describe('PHASE 0.2 — no visible catalog table captions', () => {
  it('every intelligence catalog surface renders zero <caption> elements', () => {
    const checked: string[] = [];
    for (const path of CATALOG_FILES) {
      if (!existsSync(resolve(root, path))) continue;
      checked.push(path);
      const source = read(path);
      expect(source).not.toContain('<caption');
    }
    // The catalog components must all have been checked, not silently skipped.
    for (const required of [
      'apps/web/app/components/VulnerabilityList.tsx',
      'apps/web/app/components/ExploitRadar.tsx',
      'apps/web/app/components/MalwareList.tsx',
      'apps/web/app/components/ThreatActorGraph.tsx',
      'apps/web/app/components/CampaignGraph.tsx',
      'apps/web/app/components/IocWorkbench.tsx',
    ]) {
      expect(checked).toContain(required);
    }
  });

  it('table names survive as accessible names on the table element', () => {
    expect(read('apps/web/app/components/VulnerabilityList.tsx')).toContain(
      'aria-label="Vulnerability intelligence records"',
    );
    expect(read('apps/web/app/components/ExploitRadar.tsx')).toContain(
      'aria-label="Exploit and weaponization radar rows"',
    );
    expect(read('apps/web/app/components/MalwareList.tsx')).toContain('aria-label={caption}');
    expect(read('apps/web/app/components/ThreatActorGraph.tsx')).toContain(
      'aria-label="MITRE ATT&amp;CK threat actor catalog with live correlation"',
    );
    expect(read('apps/web/app/components/CampaignGraph.tsx')).toContain('aria-label="MITRE ATT&amp;CK campaigns"');
    expect(read('apps/web/app/components/IocWorkbench.tsx')).toContain('aria-label="Defanged live indicators"');
  });
});

describe('PHASE 0.2 — vulnerabilities default to latest-first', () => {
  it('resolves latest as the product default', () => {
    expect(DEFAULT_VULNERABILITY_SORT).toBe('latest');
    expect(resolveVulnerabilitySortMode(undefined)).toBe('latest');
    expect(resolveVulnerabilitySortMode(null)).toBe('latest');
    expect(resolveVulnerabilitySortMode('')).toBe('latest');
    expect(resolveVulnerabilitySortMode('nonsense')).toBe('latest');
    expect(resolveVulnerabilitySortMode(' LATEST ')).toBe('latest');
    expect(resolveVulnerabilitySortMode('updated')).toBe('updated');
    expect(resolveVulnerabilitySortMode('triage')).toBe('triage');
  });

  it('latest orders by published_at DESC, then modified_at DESC', () => {
    expect(vulnerabilityListOrderBy('latest')).toBe(VULNERABILITY_SORT_ORDER_BY.latest);
    expect(VULNERABILITY_SORT_ORDER_BY.latest.indexOf('published_at DESC')).toBe(0);
    expect(VULNERABILITY_SORT_ORDER_BY.latest).toContain('modified_at DESC');
    expect(VULNERABILITY_SORT_ORDER_BY.updated).toBe('COALESCE(modified_at, published_at) DESC, cve_id ASC');
  });

  it('triage puts KEV rows first in KEV-addition order', () => {
    const triage = vulnerabilityListOrderBy('triage');
    expect(triage.indexOf('is_exploited_in_wild DESC')).toBe(0);
    expect(triage.indexOf('kev_date_added DESC')).toBeGreaterThan(triage.indexOf('is_exploited_in_wild DESC'));
    expect(triage.indexOf('modified_at DESC')).toBeGreaterThan(triage.indexOf('kev_date_added DESC'));
    // A newer KEV listing must never sit behind an older one.
    expect(triage).not.toContain('kev_date_added ASC');
  });

  it('the list route applies the resolved order and the triage filters', () => {
    const api = read('workers/api/src/index.ts');
    expect(api).toContain("resolveVulnerabilitySortMode(url.searchParams.get('sort'))");
    expect(api).toContain('ORDER BY ${listOrderBy}');
    expect(api).toContain("url.searchParams.get('has_poc')");
    expect(api).toContain('sort: sortMode');
  });

  it('the web list sends the sort and triage filters to the API', () => {
    const api = read('apps/web/app/lib/api.ts');
    expect(api).toContain('query.set("sort", params.sort)');
    expect(api).toContain('query.set("kev", "true")');
    expect(api).toContain('query.set("has_poc", "true")');
    const page = read('apps/web/app/intelligence/vulnerabilities/page.tsx');
    expect(page).toContain('parseSort(params.sort)');
    expect(page).toContain('initialSort={sort}');
  });
});

describe('PHASE 0.2 — vulnerabilities table polish', () => {
  it('shows CVSS and EPSS instead of CONFIDENCE and duplicate STATE', () => {
    const list = read('apps/web/app/components/VulnerabilityList.tsx');
    expect(list).toContain('header: "CVSS"');
    expect(list).toContain('header: "EPSS"');
    expect(list).not.toContain('header: "CONFIDENCE"');
    expect(list).not.toContain('header: "STATE"');
    expect(list).toContain('score.toFixed(1)');
    expect(list).toContain('Math.round(score * 100)');
  });

  it('renders the triage pills and a compact source cell', () => {
    const list = read('apps/web/app/components/VulnerabilityList.tsx');
    for (const pill of ['LATEST', 'RECENTLY UPDATED', 'CISA KEV', 'PRIORITY TRIAGE', 'CRITICAL', 'HAS POC']) {
      expect(list).toContain(`label: "${pill}"`);
    }
    expect(list).toContain('vulnerability-source');
    expect(list).toContain('title={sources.join(" · ") || undefined}');
  });

  it('the KEV badge dot is high-urgency, and cells never break mid-word', () => {
    const overrides = read('apps/web/app/vulnerability-overrides.css');
    expect(overrides).toContain('background:#ff2d55');
    expect(overrides).not.toContain('#2ecc71');
    const css = read('apps/web/app/vulnerability-list.css');
    expect(css).toContain('.vulnerability-table td{white-space:nowrap}');
    expect(css).toContain('.vulnerability-triage{');
    expect(css).toContain('.vulnerability-pill.active{');
  });
});
