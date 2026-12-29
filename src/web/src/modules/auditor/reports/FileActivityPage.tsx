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
  PageHeader,
  PageLoader,
  Pager,
  SearchField,
  SkeletonRows,
  ToneTag,
  fmtDateTime,
  rangeFor,
  useToast,
  type Column,
  type DateRange,
} from '@lepide/ds-react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import { api } from '../../../shared/api/client';
import { hasPermission } from '../../../shared/session/session';
import { NoAccess } from '../../../shared/settings-layout/SettingsLayout';
import { daysCovered, tenantDaysToInstants, tenantNow, toTenantTime } from '../../../shared/time/tenantTime';
import { useDebounced } from '../../../shared/ui/useDebounced';
import { CLASSES, OPERATIONS, operationOf, pathSearchError, recordsLine, sourceWarnings, type AuditEvent } from './fileActivityRules';

/** The address of auditor.md report 27 in the shared report view (auditor-report-view.md). */
export const FILE_ACTIVITY_ROUTE = '/auditor/reports/auditor.fs_all_activity';

const TITLE = 'All file and folder activity';
const SORTS = [
  { value: '-occurredAt', label: 'When, newest first' },
  { value: 'occurredAt', label: 'When, oldest first' },
];
const NO_FILTERS = { server: '', operation: '', targetClass: '', outcome: '' };

/** "All file and folder activity": who opened, changed, moved or deleted what on the file servers. */
export function FileActivityPage() {
  const session = useCurrentSession();
  const allowed = hasPermission(session, 'auditor.events.view') && session.modules.some((m) => m.key === 'auditor' && m.accessible);
  return allowed ? (
    <Report />
  ) : (
    <div className="sub">
      <PageHeader crumbs={[{ label: 'Home', to: '/' }, { label: 'Auditor' }, { label: TITLE }]} title={TITLE} />
      <NoAccess />
    </div>
  );
}

function Report() {
  const session = useCurrentSession();
  const navigate = useNavigate();
  const toast = useToast();
  const zone = session.settings.timeZone;
  const [range, setRange] = useState<DateRange>(() => ({ preset: 'Last 7 days', ...rangeFor('Last 7 days', tenantNow(zone)) }));
  const [filters, setFilters] = useState(NO_FILTERS);
  const [who, setWho] = useState('');
  const [path, setPath] = useState('');
  const [sort, setSort] = useState('-occurredAt');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [open, setOpen] = useState<AuditEvent | null>(null);

  const instants = useMemo(() => tenantDaysToInstants(range.from, range.to, zone), [range, zone]);
  const whoText = useDebounced(who, 400).trim();
  const whoTerm = whoText.length >= 2 ? whoText : '';
  const pathText = useDebounced(path, 400).trim();
  const pathError = pathSearchError(pathText, daysCovered(range.from, range.to));
  const pathTerm = pathError ? '' : pathText;
  useEffect(() => setPage(1), [instants, filters, whoTerm, pathTerm, sort]);

  const sources = useQuery({
    queryKey: ['auditor-sources'],
    enabled: hasPermission(session, 'auditor.reports.view'),
    queryFn: async () => {
      const { data } = await api.GET('/api/v1/auditor/sources');
      if (!data) throw new Error('The audited sources could not load.');
      return data.items.filter((s) => s.kind === 'windows_file_server');
    },
  });
  const list = useQuery({
    queryKey: ['auditor-events', 'file', instants, filters, whoTerm, pathTerm, sort, page, pageSize],
    enabled: !pathError,
    retry: false,
    placeholderData: keepPreviousData,
    queryFn: async () => {
      const query: Record<string, string | number> = {
        page,
        pageSize,
        sort,
        'filter[occurredAt][gte]': instants.gte,
        'filter[occurredAt][lte]': instants.lte,
        'filter[sourceKind]': 'windows_file_server',
        'filter[category][in]': 'file_activity,permission_change',
      };
      if (filters.server) query['filter[dataSourceId]'] = filters.server;
      if (filters.operation) query['filter[operation]'] = filters.operation;
      if (filters.targetClass) query['filter[targetClass]'] = filters.targetClass;
      if (filters.outcome) query['filter[outcome]'] = filters.outcome;
      if (whoTerm) query['filter[actorName][contains]'] = whoTerm;
      if (pathTerm) query.q = pathTerm;
      const { data, error } = await api.GET('/api/v1/auditor/events', { params: { query: query as never } });
      if (!data) throw new Error((error as { detail?: string } | undefined)?.detail ?? 'Check your connection, then try again.');
      return data;
    },
  });

  function applyRange(next: DateRange) {
    if (daysCovered(next.from, next.to) > 366) {
      toast({ variant: 'error', title: 'Range too long', message: 'Choose a range of 366 days or less.' });
      return;
    }

    setRange(next);
  }

  const set = (change: Partial<typeof NO_FILTERS>) => setFilters((f) => ({ ...f, ...change }));
  const filtered = Boolean(who || path || Object.values(filters).some(Boolean));
  const servers = sources.data ?? [];
  const covered = filters.server ? servers.filter((s) => s.dataSourceId === filters.server) : servers;
  const nothingYet = sources.isSuccess && servers.length > 0 && servers.every((s) => !s.lastEventAt);

  const columns: Column<AuditEvent>[] = [
    { key: 'when', header: 'When', value: (r) => fmtDateTime(toTenantTime(r.occurredAt, zone)), width: 175 },
    { key: 'who', header: 'Who', value: (r) => r.actor.name ?? 'Unknown account', width: 120 },
    {
      key: 'operation',
      header: 'Operation',
      value: (r) => operationOf(r.operation).label,
      width: 165,
      render: (r) => (
        <span className="row">
          <ToneTag tone={operationOf(r.operation).tone}>{operationOf(r.operation).label}</ToneTag>
          {r.outcome === 'failure' && <Chip tone="bad">Failed</Chip>}
        </span>
      ),
    },
    // The name has its own column: at the end of a long path it is the part that would be cut off.
    { key: 'name', header: 'File or folder', value: (r) => r.target.name ?? 'Not recorded', minWidth: 190 },
    { key: 'what', header: 'What', value: (r) => r.what, minWidth: 230 },
    { key: 'path', header: 'Path', value: (r) => r.target.path ?? 'Not recorded', minWidth: 300 },
    { key: 'server', header: 'Server name', value: (r) => r.dataSource.name, width: 200 },
    { key: 'from', header: 'From', value: (r) => r.fromHost ?? r.fromIp ?? 'Not recorded', width: 140 },
  ];

  const data = list.data;
  const pages = data ? Math.max(1, Math.min(Math.ceil(data.total / pageSize), Math.floor(10_000 / pageSize))) : 1;

  return (
    <div className="sub">
      <PageHeader
        crumbs={[{ label: 'Home', to: '/' }, { label: 'Auditor' }, { label: 'File server' }, { label: TITLE }]}
        title={TITLE}
        actions={
          <>
            <Button variant="ghost" icon="refresh" onClick={() => void Promise.all([list.refetch(), sources.refetch()])}>
              Refresh
            </Button>
            <DateRangePicker label="Date range" value={range} onApply={applyRange} align="right" />
          </>
        }
      />
      <div className="stack">
        {sourceWarnings(covered, instants, zone).map((text) => (
          <Banner key={text} tone="warning">
            {text}
          </Banner>
        ))}
        {sources.isSuccess && servers.length === 0 && !data?.total ? (
          <EmptyState
            title="No file servers yet"
            message="Add a file server to see who opens, changes and deletes its files."
            action={
              hasPermission(session, 'core.data_sources.view') && (
                <Button variant="primary" onClick={() => navigate('/settings/add-data-source/file-server')}>
                  Go to file servers
                </Button>
              )
            }
          />
        ) : (
          <div className="lf-card" style={{ display: 'grid', gap: 'var(--s-3, 12px)' }}>
            <div className="row row--wrap">
              <span className="grow">{data ? recordsLine(data.total, data.totalIsEstimate) : list.isError ? '' : 'Loading…'}</span>
              <Dropdown ariaLabel="Sort by" pill size="sm" value={sort} options={SORTS} onChange={setSort} />
            </div>
            <div className="row row--wrap">
              <SearchField placeholder="Path contains" ariaLabel="Search paths" value={path} onChange={setPath} />
              <SearchField placeholder="Who" ariaLabel="Search by who did it" value={who} onChange={setWho} />
              <Dropdown
                ariaLabel="Server name"
                size="sm"
                clearable
                placeholder="All servers"
                value={filters.server}
                options={servers.map((s) => ({ value: s.dataSourceId, label: s.name }))}
                onChange={(server) => set({ server })}
              />
              <Dropdown
                ariaLabel="Operation"
                size="sm"
                clearable
                placeholder="All operations"
                value={filters.operation}
                options={Object.entries(OPERATIONS).map(([value, o]) => ({ value, label: o.label }))}
                onChange={(operation) => set({ operation })}
              />
              <Dropdown
                ariaLabel="Type"
                size="sm"
                clearable
                placeholder="Files and folders"
                value={filters.targetClass}
                options={Object.entries(CLASSES).map(([value, label]) => ({ value, label }))}
                onChange={(targetClass) => set({ targetClass })}
              />
              <Dropdown
                ariaLabel="Outcome"
                size="sm"
                clearable
                placeholder="Any outcome"
                value={filters.outcome}
                options={[
                  { value: 'success', label: 'Succeeded' },
                  { value: 'failure', label: 'Failed' },
                ]}
                onChange={(outcome) => set({ outcome })}
              />
              {filtered && (
                <Button
                  variant="ghost"
                  onClick={() => {
                    setFilters(NO_FILTERS);
                    setWho('');
                    setPath('');
                  }}
                >
                  Clear filters
                </Button>
              )}
            </div>
            {pathError && <p className="lf-muted">{pathError}</p>}
            {list.isError ? (
              <EmptyState tone="error" title="The report couldn't load" message={list.error.message} action={<Button onClick={() => void list.refetch()}>Try again</Button>} />
            ) : data ? (
              <DataTable
                columns={columns}
                rows={data.items}
                rowKey={(r) => r.id}
                pager={false}
                flat
                filtered
                noResults={nothingYet && !filtered ? 'No file activity has been received from your file servers yet.' : 'No records match the dates and filters.'}
                onRowOpen={setOpen}
                activeKey={open?.id ?? null}
              />
            ) : (
              <SkeletonRows rows={8} cols={7} />
            )}
            {data && !list.isError && data.total > 0 && (
              <>
                <Pager
                  total={Math.min(data.total, 10_000)}
                  noun={['record', 'records']}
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
                {data.total > 10_000 && page === pages && <p className="lf-muted">Narrow the filters to see more.</p>}
              </>
            )}
          </div>
        )}
      </div>
      <EventDrawer event={open} timeZone={zone} onClose={() => setOpen(null)} />
    </div>
  );
}

/** "4 Oct 2026, 09:47:53": the table's time with its seconds, kept for evidence. */
const withSeconds = (instant: string, timeZone: string) => `${fmtDateTime(toTenantTime(instant, timeZone))}:${toTenantTime(instant, timeZone, { seconds: true }).slice(-2)}`;

/** "Event details" (auditor-report-results.md §2.5). */
function EventDrawer({ event, timeZone, onClose }: { event: AuditEvent | null; timeZone: string; onClose: () => void }) {
  const detail = useQuery({
    queryKey: ['auditor-event', event?.id],
    enabled: event !== null,
    retry: false,
    queryFn: async () => {
      const { data, response } = await api.GET('/api/v1/auditor/events/{id}', {
        params: { path: { id: event!.id }, query: { occurredAt: event!.occurredAt } },
      });
      if (response.status === 404) return null;
      if (!data) throw new Error('The event could not load.');
      return data;
    },
  });
  const d = detail.data;
  const e = d?.event;
  const raw = d?.raw && typeof d.raw === 'object' ? Object.entries(d.raw as Record<string, unknown>).filter(([, v]) => v !== null) : [];

  return (
    <Drawer open={event !== null} onClose={onClose} width="md" title="Event details" footer={<Button onClick={onClose}>Close</Button>}>
      {detail.isError ? (
        <EmptyState compact tone="error" title="The event could not be loaded" action={<Button onClick={() => void detail.refetch()}>Try again</Button>} />
      ) : d === null ? (
        <EmptyState compact title="This event is no longer available" message="It may have been removed because it is older than the retention period." />
      ) : !d || !e ? (
        <PageLoader />
      ) : (
        <div className="stack">
          <p>
            <strong>{e.statement}</strong>
          </p>
          <KeyValues
            items={[
              { label: 'Who', value: e.actor.name ?? 'Unknown account' },
              { label: 'Operation', value: <ToneTag tone={operationOf(e.operation).tone}>{operationOf(e.operation).label}</ToneTag> },
              { label: 'Outcome', value: e.outcome === 'failure' ? <ToneTag tone="bad">Failed</ToneTag> : <ToneTag tone="good">Succeeded</ToneTag> },
              { label: 'Type', value: CLASSES[e.target.class ?? ''] ?? e.target.class ?? '—' },
              { label: 'Path', value: e.target.path ?? 'Not recorded', wide: true },
              {
                label: 'When',
                value: (
                  <span className="row">
                    {withSeconds(e.occurredAt, timeZone)}
                    {e.timeSuspect && <Chip tone="warn">Source clock ahead</Chip>}
                  </span>
                ),
              },
              { label: 'Received', value: fmtDateTime(toTenantTime(e.receivedAt, timeZone)) },
              { label: 'Where', value: e.where ?? '—' },
              { label: 'From', value: e.fromHost ?? 'Not recorded' },
              { label: 'From IP address', value: e.fromIp ?? 'Not recorded' },
              { label: 'Process', value: d.process ?? 'Not recorded' },
              { label: 'Data source', value: e.dataSource.name },
            ]}
          />
          {d.changes.length > 0 && (
            <>
              <p className="section-label">What changed</p>
              <DataTable
                flat
                pager={false}
                rows={d.changes}
                rowKey={(c) => c.attribute}
                columns={[
                  { key: 'attribute', header: 'Attribute', value: (c) => c.attributeLabel, title: (c) => c.attribute, width: 110 },
                  { key: 'old', header: 'Old value', value: (c) => c.old ?? '—', wrap: true },
                  { key: 'new', header: 'New value', value: (c) => c.new ?? '—', wrap: true },
                ]}
              />
            </>
          )}
          <p className="section-label">Original event</p>
          <KeyValues
            items={[
              { label: 'Record IDs', value: d.sourceRecords.join(', ') || '—' },
              ...raw.map(([label, value]) => ({ label, value: <code>{typeof value === 'string' ? value : JSON.stringify(value)}</code> })),
            ]}
          />
        </div>
      )}
    </Drawer>
  );
}
