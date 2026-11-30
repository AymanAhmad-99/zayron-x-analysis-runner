/**
 * PHASE 0.1 — strict ISO-8601 UTC at the API transport boundary.
 *
 * Legacy `intelligence_events` rows were written with SQLite's `datetime('now')`
 * default, i.e. `YYYY-MM-DD HH:MM:SS` (space separated, no zone). That shape is
 * a valid SQLite datetime but NOT a valid ISO-8601 instant, so it leaked into
 * `/api/v1/intelligence/:id` and then into JSON-LD `datePublished`.
 *
 * The stored value is UTC (SQLite `datetime()` is UTC by construction). This
 * helper only changes the REPRESENTATION, never the instant: a space-separated
 * datetime becomes `YYYY-MM-DDTHH:MM:SSZ`. Anything that is already a valid
 * ISO-8601 instant is returned in UTC form; anything unparseable becomes null
 * rather than being passed through in a non-ISO shape.
 */
const SQLITE_DATETIME = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z?$/;
const DATE_ONLY = /^(\d{4}-\d{2}-\d{2})$/;
const EXPLICIT_ZONE = /(?:Z|[+-]\d{2}:?\d{2})$/i;

export function toIsoUtc(value: unknown): string | null {
  if (value === null || value === undefined || typeof value !== 'string') return null;
  const token = value.trim();
  if (!token) return null;

  // Legacy SQLite datetime: `2026-09-11 20:56:08` (UTC, no zone suffix).
  const sqlite = SQLITE_DATETIME.exec(token);
  if (sqlite) {
    const fraction = sqlite[3] ? `.${sqlite[3]}` : '';
    return `${sqlite[1]}T${sqlite[2]}${fraction}Z`;
  }

  // A stored calendar date has no time component; the instant is its UTC midnight.
  const dateOnly = DATE_ONLY.exec(token);
  if (dateOnly) return `${dateOnly[1]}T00:00:00Z`;

  // Already zoned: normalise an explicit numeric offset to UTC `Z`.
  if (EXPLICIT_ZONE.test(token)) {
    const parsed = Date.parse(token);
    return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
  }

  return null;
}
