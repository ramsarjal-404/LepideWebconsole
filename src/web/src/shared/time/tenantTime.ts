/**
 * Dates in the tenant's time zone (core.md §9.9, GR-8). Every date the console shows is `fmtDate(toTenantTime(x))` or
 * `fmtDateTime(toTenantTime(x))`; date-range presets are worked out from `tenantNow(zone)`.
 */

const pad = (n: number) => String(n).padStart(2, '0');

function partsIn(instant: Date, timeZone: string) {
  const formatter = new Intl.DateTimeFormat('en-GB', {
    timeZone,
    hourCycle: 'h23',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
  const get = (type: string) => Number(formatter.formatToParts(instant).find((p) => p.type === type)?.value ?? 0);
  return { year: get('year'), month: get('month'), day: get('day'), hour: get('hour'), minute: get('minute'), second: get('second') };
}

/** "yyyy-mm-dd hh:mm" (or with ":ss") in the tenant's wall-clock time: the text the design system's formatters accept. */
export function toTenantTime(instant: string | Date, timeZone: string, options: { seconds?: boolean } = {}): string {
  const date = typeof instant === 'string' ? new Date(instant) : instant;
  const p = partsIn(date, timeZone);
  const text = `${p.year}-${pad(p.month)}-${pad(p.day)} ${pad(p.hour)}:${pad(p.minute)}`;
  return options.seconds ? `${text}:${pad(p.second)}` : text;
}

/** An instant as a local Date whose fields are the tenant's wall-clock time, for `fmtDate` (which takes a Date). */
export function toTenantDate(instant: string | Date, timeZone: string): Date {
  const p = partsIn(typeof instant === 'string' ? new Date(instant) : instant, timeZone);
  return new Date(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
}

/**
 * The tenant's present wall-clock time as a local Date (its year, month, day and time fields are the tenant's), for `rangeFor(preset, now)`,
 * so "Today" is the tenant's day and not the browser's.
 */
export function tenantNow(timeZone: string, at: Date = new Date()): Date {
  const p = partsIn(at, timeZone);
  return new Date(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
}

/** The instant at which the tenant's clock shows the given wall-clock time. */
export function tenantWallToInstant(year: number, month: number, day: number, hour: number, minute: number, second: number, timeZone: string): Date {
  // Start from the time as if it were UTC, then correct by the zone's offset at that moment (twice, to settle across a change of offset).
  const wanted = Date.UTC(year, month - 1, day, hour, minute, second);
  let guess = wanted;
  for (let i = 0; i < 2; i++) {
    const p = partsIn(new Date(guess), timeZone);
    const shown = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
    guess += wanted - shown;
  }

  return new Date(guess);
}

/** A range of tenant days (local Dates from the date picker) as UTC instants: 00:00:00 on the first day to 23:59:59 on the last (settings-logs.md §2.2). */
export function tenantDaysToInstants(from: Date, to: Date, timeZone: string): { gte: string; lte: string } {
  const start = tenantWallToInstant(from.getFullYear(), from.getMonth() + 1, from.getDate(), 0, 0, 0, timeZone);
  const end = tenantWallToInstant(to.getFullYear(), to.getMonth() + 1, to.getDate(), 23, 59, 59, timeZone);
  return { gte: start.toISOString(), lte: end.toISOString() };
}

/** Whole days covered by a range of local Dates, both ends included. */
export function daysCovered(from: Date, to: Date): number {
  const a = Date.UTC(from.getFullYear(), from.getMonth(), from.getDate());
  const b = Date.UTC(to.getFullYear(), to.getMonth(), to.getDate());
  return Math.round((b - a) / 86_400_000) + 1;
}
