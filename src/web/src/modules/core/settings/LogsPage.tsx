import {
  Banner,
  Button,
  Chip,
  DataTable,
  DateRangePicker,
  Drawer,
  Dropdown,
  EmptyState,
  KeyValues,
  Pager,
  SearchField,
  SkeletonRows,
  ToneTag,
  fmtDate,
  fmtDateTime,
  rangeFor,
  useToast,
  type Column,
  type DateRange,
} from '@lepide/ds-react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import { api } from '../../../shared/api/client';
import type { components } from '../../../shared/api/schema';
import { SettingsPage } from '../../../shared/settings-layout/SettingsLayout';
import { daysCovered, tenantDaysToInstants, tenantNow, toTenantTime } from '../../../shared/time/tenantTime';

type Item = components['schemas']['AuditLogItem'];
type Entry = components['schemas']['AuditLogEntry'];

const SORTS = [
  { value: '-occurredAt', label: 'Performed on, newest first' },
  { value: 'occurredAt', label: 'Performed on, oldest first' },
];
const ACTOR_KINDS: Record<string, string> = { user: 'User', api_key: 'API key', service: 'Service', ai: 'Lepide AI' };

/** "1,204 entries", "About 148,000 entries", "1 entry" (settings-logs.md §2.1). */
export function countLine(total: number, estimate: boolean): string {
  const n = total.toLocaleString('en-GB');
  return `${estimate ? 'About ' : ''}${n} ${total === 1 ? 'entry' : 'entries'}`;
}

/** The text of the integrity banner (settings-logs.md §2.5), or null. */
export function integrityText(result: components['schemas']['AuditIntegrity'], timeZone: string): string | null {
  if (result.result !== 'broken' || !result.checkedAt) {
    return null;
  }

  const when = fmtDateTime(toTenantTime(result.checkedAt, timeZone));
  return result.reason === 'truncated_or_rewritten'
    ? `The audit log failed its integrity check on ${when}. Entries recorded up to that check are missing or have been replaced.`
    : `The audit log failed its integrity check on ${when}. Entry ${(result.firstBadSeq ?? 0).toLocaleString('en-GB')} or a later entry may have been changed.`;
}

function useDebounced(value: string, delay: number): string {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setDebounced(value), delay);
    return () => window.clearTimeout(t);
  }, [value, delay]);
  return debounced;
}

/** A search filter is sent with 2 or more characters; an emptied field clears it (§2.2). */
const searchTerm = (text: string) => (text.trim().length >= 2 ? text.trim() : '');

/** `/settings/logs` (settings-logs.md): the platform audit log. */
export function LogsPage() {
  const session = useCurrentSession();
  const toast = useToast();
  const zone = session.settings.timeZone;
  const initial = useMemo<DateRange>(() => ({ preset: 'Last 7 days', ...rangeFor('Last 7 days', tenantNow(zone)) }), [zone]);
  const [picked, setPicked] = useState<DateRange>(initial);
  const [range, setRange] = useState<DateRange>(initial);
  const [generation, setGeneration] = useState(0);
  const [action, setAction] = useState('');
  const [actor, setActor] = useState('');
  const [sort, setSort] = useState('-occurredAt');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [open, setOpen] = useState<number | null>(null);
  const generate = useRef<HTMLButtonElement>(null);
  const actionTerm = searchTerm(useDebounced(action, 400));
  const actorTerm = searchTerm(useDebounced(actor, 400));

  useEffect(() => setPage(1), [actionTerm, actorTerm, sort]);

  const instants = tenantDaysToInstants(range.from, range.to, zone);
  const list = useQuery({
    queryKey: ['audit-log', instants, actionTerm, actorTerm, sort, page, pageSize, generation],
    queryFn: async () => {
      const query: Record<string, string | number> = {
        page,
        pageSize,
        sort,
        'filter[occurredAt][gte]': instants.gte,
        'filter[occurredAt][lte]': instants.lte,
      };
      if (actionTerm) query['filter[summary][contains]'] = actionTerm;
      if (actorTerm) query['filter[actorName][contains]'] = actorTerm;
      const { data } = await api.GET('/api/v1/audit-log', { params: { query: query as never } });
      if (!data) {
        throw new Error('The log could not load.');
      }

      return data;
    },
  });
  const integrity = useQuery({
    queryKey: ['audit-log-integrity'],
    queryFn: async () => (await api.GET('/api/v1/audit-log/integrity')).data ?? null,
  });
  const banner = integrity.data ? integrityText(integrity.data, zone) : null;

  function runGenerate() {
    if (daysCovered(picked.from, picked.to) > 366) {
      toast({ variant: 'error', title: 'Range too long', message: 'Choose a range of 366 days or less.', anchor: generate.current });
      return;
    }

    setRange(picked);
    setPage(1);
    setGeneration((g) => g + 1);
  }

  const columns: Column<Item>[] = [
    {
      key: 'summary',
      header: 'Action',
      value: (r) => r.summary,
      title: (r) => r.summary,
      render: (r) => (
        <span className="row">
          <span>{r.summary}</span>
          {r.outcome === 'failure' && <Chip tone="bad">Failed</Chip>}
        </span>
      ),
    },
    { key: 'actorName', header: 'By whom', value: (r) => r.actorName },
    { key: 'occurredAt', header: 'Performed on', value: (r) => fmtDateTime(toTenantTime(r.occurredAt, zone)), width: 200 },
  ];

  const data = list.data;
  const pages = data ? Math.max(1, Math.min(Math.ceil(data.total / pageSize), Math.floor(10_000 / pageSize))) : 1;
  const filteredBySearch = actionTerm || actorTerm;
  const noResults = filteredBySearch
    ? `No log entries match "${actionTerm || actorTerm}".`
    : `No log entries between ${fmtDate(range.from)} and ${fmtDate(range.to)}.`;

  return (
    <SettingsPage
      section="logs"
      actions={
        <>
          <DateRangePicker label="Date range" value={picked} onApply={setPicked} align="right" />
          <Button ref={generate} variant="primary" onClick={runGenerate}>
            Generate logs
          </Button>
        </>
      }
    >
      {banner && <Banner tone="error">{banner}</Banner>}
      {list.isError ? (
        <EmptyState tone="error" title="The log couldn't load" message="Check your connection, then try again." action={<Button onClick={() => void list.refetch()}>Try again</Button>} />
      ) : (
        <div className="lf-card">
          <div className="row row--wrap">
            <span className="grow">{data ? countLine(data.total, data.totalIsEstimate) : 'Loading…'}</span>
            <SearchField placeholder="Action" ariaLabel="Search actions" value={action} onChange={setAction} />
            <SearchField placeholder="By whom" ariaLabel="Search by who did it" value={actor} onChange={setActor} />
            <Dropdown ariaLabel="Sort by" pill size="sm" value={sort} options={SORTS} onChange={setSort} />
          </div>
          {data ? (
            <DataTable
              columns={columns}
              rows={data.items}
              rowKey={(r) => String(r.seq)}
              pager={false}
              flat
              filtered
              noResults={noResults}
              onRowOpen={(r) => setOpen(r.seq)}
            />
          ) : (
            <SkeletonRows rows={8} cols={3} />
          )}
          {data && data.total > 0 && (
            <>
              <Pager
                total={Math.min(data.total, 10_000)}
                noun={['entry', 'entries']}
                page={page}
                pages={pages}
                size={pageSize}
                sizes={[10, 25, 50, 100]}
                onPage={setPage}
                onSize={(s) => {
                  setPageSize(s);
                  setPage(1);
                }}
              />
              {data.total > 10_000 && page === pages && <p className="lf-muted">Narrow the filters or export to see more.</p>}
            </>
          )}
        </div>
      )}
      <EntryDrawer seq={open} timeZone={zone} onClose={() => setOpen(null)} />
    </SettingsPage>
  );
}

function detailValue(value: unknown) {
  return value !== null && typeof value === 'object' ? <code>{JSON.stringify(value)}</code> : String(value ?? '—');
}

/** The row detail (settings-logs.md §2.3). */
function EntryDrawer({ seq, timeZone, onClose }: { seq: number | null; timeZone: string; onClose: () => void }) {
  const entry = useQuery({
    queryKey: ['audit-log-entry', seq],
    enabled: seq !== null,
    queryFn: async () => {
      const { data } = await api.GET('/api/v1/audit-log/{seq}', { params: { path: { seq: seq! } } });
      if (!data) {
        throw new Error('The entry could not load.');
      }

      return data;
    },
  });
  const e: Entry | undefined = entry.data;
  const details = e?.details && typeof e.details === 'object' ? Object.entries(e.details as Record<string, unknown>) : [];

  return (
    <Drawer open={seq !== null} onClose={onClose} width="md" title="Log entry" subtitle={e ? fmtDateTime(toTenantTime(e.occurredAt, timeZone)) : undefined}>
      {entry.isError ? (
        <EmptyState compact tone="error" title="This entry couldn't load" action={<Button onClick={() => void entry.refetch()}>Try again</Button>} />
      ) : !e ? (
        <SkeletonRows rows={6} cols={2} />
      ) : (
        <div className="stack">
          <KeyValues
            items={[
              { label: 'Action', value: e.summary, wide: true },
              { label: 'By whom', value: e.actorName },
              { label: 'Actor type', value: ACTOR_KINDS[e.actorKind] ?? e.actorKind },
              { label: 'Performed on', value: toTenantTime(e.occurredAt, timeZone, { seconds: true }) },
              { label: 'Outcome', value: e.outcome === 'failure' ? <ToneTag tone="bad">Failed</ToneTag> : <ToneTag tone="good">Succeeded</ToneTag> },
              { label: 'Target', value: e.targetName ? `${e.targetName}${e.targetKind ? ` (${e.targetKind})` : ''}` : '—' },
              { label: 'IP address', value: e.ip ? <code>{e.ip}</code> : '—' },
              { label: 'Timestamp (UTC)', value: <code>{e.occurredAt}</code> },
              { label: 'Correlation ID', value: e.correlationId ? <code>{e.correlationId}</code> : '—' },
              { label: 'Sequence', value: e.seq.toLocaleString('en-GB') },
              { label: 'Hash', value: <code>{e.hash}</code>, wide: true },
            ]}
          />
          {details.length > 0 && (
            <>
              <p className="section-label">Details</p>
              <KeyValues items={details.map(([key, value]) => ({ label: key, value: detailValue(value) }))} />
            </>
          )}
        </div>
      )}
    </Drawer>
  );
}
