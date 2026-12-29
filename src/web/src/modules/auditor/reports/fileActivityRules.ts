import { fmtDateTime, type StatusTone } from '@lepide/ds-react';
import type { components } from '../../../shared/api/schema';
import { toTenantTime } from '../../../shared/time/tenantTime';

export type AuditEvent = components['schemas']['AuditEventItem'];
export type AuditedSource = components['schemas']['AuditedSource'];

/** The operations of file and folder events with their labels and tones (auditor.md §9.2). */
export const OPERATIONS: Record<string, { label: string; tone: StatusTone }> = {
  read: { label: 'Read', tone: 'none' },
  create: { label: 'Created', tone: 'good' },
  modify: { label: 'Modified', tone: 'info' },
  delete: { label: 'Deleted', tone: 'bad' },
  move: { label: 'Moved', tone: 'none' },
  rename: { label: 'Renamed', tone: 'none' },
  permission_change: { label: 'Permission changed', tone: 'warn' },
  owner_change: { label: 'Owner changed', tone: 'none' },
};

export const operationOf = (key: string) => OPERATIONS[key] ?? { label: key, tone: 'none' as StatusTone };

export const CLASSES: Record<string, string> = { file: 'File', folder: 'Folder' };

/** "48,213 records", "About 250,000 records", "1 record" (auditor-report-results.md §2.1). */
export function recordsLine(total: number, estimate: boolean): string {
  return `${estimate ? 'About ' : ''}${total.toLocaleString('en-GB')} ${total === 1 ? 'record' : 'records'}`;
}

/** Why a path search can't be sent yet, or null (auditor.md §4.2). */
export function pathSearchError(text: string, days: number): string | null {
  const length = text.trim().length;
  if (length === 0) return null;
  if (length < 3) return 'Enter at least 3 characters to search paths.';
  return days > 31 ? 'Choose a range of 31 days or less to search paths.' : null;
}

const names = (sources: AuditedSource[]) =>
  sources.length > 3
    ? `${sources
        .slice(0, 3)
        .map((s) => s.name)
        .join(', ')} and ${sources.length - 3} more`
    : sources.map((s) => s.name).join(', ');

/** The source warnings above the results (auditor-report-view.md §2.7), for the servers the report covers. */
export function sourceWarnings(sources: AuditedSource[], range: { gte: string; lte: string }, timeZone: string): string[] {
  const at = (instant: string) => fmtDateTime(toTenantTime(instant, timeZone));
  const warnings: string[] = [];
  const stopped = sources.filter((s) => s.status === 'failed' || s.status === 'stopped');
  if (stopped.length === 1) {
    const last = stopped[0]!.lastEventAt;
    warnings.push(`Collection from ${stopped[0]!.name} has stopped. ${last ? `Events after ${at(last)} may be missing.` : 'No events have been received from it.'}`);
  } else if (stopped.length > 1) {
    warnings.push(`Collection from ${names(stopped)} has stopped. Recent events may be missing.`);
  }

  const gaps = sources.flatMap((s) => s.gaps.filter((g) => new Date(g.from) <= new Date(range.lte) && new Date(g.to) >= new Date(range.gte)).map((g) => ({ s, g })));
  if (gaps.length === 1) {
    warnings.push(`Events from ${gaps[0]!.s.name} between ${at(gaps[0]!.g.from)} and ${at(gaps[0]!.g.to)} were not collected.`);
  } else if (gaps.length > 1) {
    warnings.push(`Some events from ${names([...new Set(gaps.map((x) => x.s))])} in this range were not collected.`);
  }

  return warnings;
}
