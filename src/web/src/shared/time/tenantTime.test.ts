import { fmtDateTime, rangeFor } from '@lepide/ds-react';
import { daysCovered, tenantDaysToInstants, tenantNow, toTenantTime } from './tenantTime';

describe('tenant time (core.md §9.9, TC-CORE-53)', () => {
  const instant = '2026-11-25T23:30:15Z';

  it('shows one instant in each tenant zone, with and without seconds', () => {
    expect(toTenantTime(instant, 'Europe/London')).toBe('2026-11-25 23:30');
    expect(toTenantTime(instant, 'Asia/Kolkata')).toBe('2026-11-26 05:00');
    expect(toTenantTime(instant, 'America/New_York')).toBe('2026-11-25 18:30');
    expect(toTenantTime(instant, 'Asia/Kolkata', { seconds: true })).toBe('2026-11-26 05:00:15');
  });

  it('follows daylight saving', () => {
    expect(toTenantTime('2026-07-01T12:00:00Z', 'Europe/London')).toBe('2026-07-01 13:00');
    expect(toTenantTime('2026-03-29T00:30:00Z', 'Europe/London')).toBe('2026-03-29 00:30');
    expect(toTenantTime('2026-03-29T01:30:00Z', 'Europe/London')).toBe('2026-03-29 02:30');
  });

  it('gives text the design system formatter accepts', () => {
    expect(fmtDateTime(toTenantTime(instant, 'Asia/Kolkata'))).toBe('26 Nov 2026, 05:00');
  });

  it('makes "Today" the tenant day when it differs from the browser day', () => {
    const now = tenantNow('Asia/Kolkata', new Date(instant));
    const today = rangeFor('Today', now);
    expect([today.from.getDate(), today.to.getDate()]).toEqual([26, 26]);
    expect(tenantDaysToInstants(today.from, today.to, 'Asia/Kolkata')).toEqual({ gte: '2026-11-25T18:30:00.000Z', lte: '2026-11-26T18:29:59.000Z' });
  });

  it('counts the days a range covers', () => {
    expect(daysCovered(new Date(2026, 0, 1), new Date(2026, 11, 31))).toBe(365);
    expect(daysCovered(new Date(2026, 10, 25), new Date(2026, 10, 25))).toBe(1);
  });
});
