/**
 * PHASE 0.1 — strict ISO-8601 UTC for rendered dates.
 *
 * The API normalises `intelligence_events` timestamps, but the web client also
 * renders dates from payloads it did not build (an older API deployment, a
 * collector fallback), so the render boundary applies the same rule instead of
 * trusting the transport shape.
 *
 * Identical semantics to `workers/api/src/isoTimestamp.ts` (asserted in
 * `tests/unit/phase0_1_legacy_event_iso_normalization.test.ts`).
 */
const SQLITE_DATETIME = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z?$/;
const DATE_ONLY = /^(\d{4}-\d{2}-\d{2})$/;
const EXPLICIT_ZONE = /(?:Z|[+-]\d{2}:?\d{2})$/i;

export function toIsoUtc(value: unknown): string | null {
  if (value === null || value === undefined || typeof value !== 'string') return null;
  const token = value.trim();
  if (!token) return null;

  const sqlite = SQLITE_DATETIME.exec(token);
  if (sqlite) {
    const fraction = sqlite[3] ? `.${sqlite[3]}` : '';
    return `${sqlite[1]}T${sqlite[2]}${fraction}Z`;
  }

  const dateOnly = DATE_ONLY.exec(token);
  if (dateOnly) return `${dateOnly[1]}T00:00:00Z`;

  if (EXPLICIT_ZONE.test(token)) {
    const parsed = Date.parse(token);
    return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
  }

  return null;
}

/**
 * The dates a vulnerability dossier may publish in JSON-LD.
 *
 * `datePublished` prefers the authoritative advisory's own publication date
 * (the source fact) over the ingest event's `first_seen_at`, which for legacy
 * rows is a SQLite datetime. `dateModified` keeps the 16D.3 chain — report
 * modification, then the authority's stored last-modified date, then the
 * publication date, never the daily ingest touch — with every step normalised.
 */
export function resolveVulnerabilityJsonLdDates(input: {
  reportPublishedAt?: string | null;
  reportModifiedAt?: string | null;
  advisoryPublishedAt?: string | null;
  advisorySourceModifiedAt?: string | null;
}): { datePublished: string | null; dateModified: string | null } {
  const reportPublished = toIsoUtc(input.reportPublishedAt);
  return {
    datePublished: toIsoUtc(input.advisoryPublishedAt) ?? reportPublished,
    dateModified:
      toIsoUtc(input.reportModifiedAt) ??
      toIsoUtc(input.advisorySourceModifiedAt) ??
      reportPublished,
  };
}
