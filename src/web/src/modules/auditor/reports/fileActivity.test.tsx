import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from '../../../app/App';
import type { Session } from '../../../shared/session/session';
import { pathSearchError, recordsLine, sourceWarnings, type AuditEvent, type AuditedSource } from './fileActivityRules';

const FS01 = '00000000-0000-4000-8000-0000000000f1';

function session(permissions = ['auditor.events.view', 'auditor.reports.view'], accessible = true): Session {
  return {
    user: { id: '00000000-0000-4000-8000-000000000001', displayName: 'Ann Lee', login: 'ann.lee@corp.example.com', email: null, kind: 'local', builtIn: false, recoveryCodesLeft: 10 },
    tenant: { id: '00000000-0000-4000-8000-000000000002', name: 'Example Ltd' },
    roles: [],
    permissions: ['core.home.view', ...permissions],
    modules: [{ key: 'auditor', name: 'Auditor', licensed: accessible, accessible }],
    features: [],
    licence: { status: 'active', validTo: null, graceEndsOn: null, daysRemaining: null, readOnly: false, overMetrics: [] },
    deployment: { profile: 'self_hosted', primaryTenant: true, multiTenant: false },
    settings: { organisationName: 'Example Ltd', timeZone: 'Europe/London', dashboardRefreshMinutes: 15, aiEnabled: false, idleTimeoutMinutes: 30 },
    session: { expiresAt: null, secondFactorVerifiedAt: null },
    csrfToken: 'token',
    productVersion: '1.0.0',
  };
}

const source = (over: Partial<AuditedSource> = {}): AuditedSource => ({
  dataSourceId: FS01, name: 'fs01.lab.lepide.test', kind: 'windows_file_server', status: 'healthy', statusDetail: null, audited: true,
  eventsFrom: null, activityFrom: null, stateFrom: null, lastEventAt: '2026-07-04T08:47:00Z', gaps: [], ...over,
});

const event: AuditEvent = {
  id: '00000000-0000-4000-8000-0000000000e1', occurredAt: '2026-07-04T08:47:53Z', receivedAt: '2026-07-04T08:48:20Z',
  dataSource: { id: FS01, name: 'fs01.lab.lepide.test', kind: 'windows_file_server' }, category: 'file_activity', operation: 'rename', outcome: 'failure', timeSuspect: false,
  what: 'Tried to rename the file', statement: 'sam.roe tried to rename the file budget.xlsx.', actor: { identityId: null, name: 'sam.roe' },
  target: { kind: 'file', identityId: null, resourceId: null, class: 'file', path: '\\\\fs01.lab.lepide.test\\Finance\\budget.xlsx', name: 'budget.xlsx' },
  where: 'fs01.lab.lepide.test', fromHost: null, fromIp: '192.0.2.14',
};

/** Answers the app; returns the queries sent to GET /auditor/events. */
function stub(options: { who?: Session; sources?: AuditedSource[]; events?: AuditEvent[]; detail?: Response | unknown } = {}) {
  const queries: URLSearchParams[] = [];
  const events = options.events ?? [event];
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  vi.stubGlobal('fetch', async (input: Request) => {
    const url = new URL(input.url);
    if (url.pathname === '/api/v1/session') return json(options.who ?? session());
    if (url.pathname === '/api/v1/auditor/sources') return json({ items: options.sources ?? [source()], total: 1 });
    if (url.pathname === '/api/v1/auditor/events') {
      queries.push(url.searchParams);
      return json({ items: events, page: 1, pageSize: 50, total: events.length, totalIsEstimate: false });
    }
    if (url.pathname === `/api/v1/auditor/events/${event.id}`) {
      return options.detail instanceof Response ? options.detail
        : json({ event, changes: [], process: 'excel.exe', raw: { accessMask: '0x10000' }, sourceRecords: ['501', '502'] });
    }
    return json({ code: 'not_found' }, 404);
  });
  return queries;
}

afterEach(() => vi.unstubAllGlobals());

describe('All file and folder activity', () => {
  it('opens from /auditor on the file servers of the last 7 days, newest first', async () => {
    const queries = stub();
    render(<App initialPath="/auditor" />);

    // The first page of the file is loaded here, which takes longer than the usual second on a busy computer.
    const row = await screen.findByRole('row', { name: /budget\.xlsx/ }, { timeout: 10_000 });
    expect(within(row).getByText('4 Jul 2026, 09:47')).toBeInTheDocument();
    expect(within(row).getByText('Failed')).toBeInTheDocument();
    expect(screen.getAllByText('1 record')).not.toHaveLength(0);
    expect(queries[0]!.get('filter[sourceKind]')).toBe('windows_file_server');
    expect(queries[0]!.get('filter[category][in]')).toBe('file_activity,permission_change');
    expect(queries[0]!.get('sort')).toBe('-occurredAt');
  });

  it('sends the filters chosen, and Clear filters takes them off', async () => {
    const queries = stub();
    render(<App initialPath="/auditor" />);
    await screen.findByRole('row', { name: /budget\.xlsx/ });

    await userEvent.click(screen.getByRole('combobox', { name: 'Operation' }));
    await userEvent.click(await screen.findByRole('option', { name: 'Deleted' }));
    await userEvent.type(screen.getByLabelText('Search paths'), 'Finance');
    await userEvent.type(screen.getByLabelText('Search by who did it'), 'sam');
    await waitFor(() => {
      const last = queries.at(-1)!;
      expect([last.get('filter[operation]'), last.get('q'), last.get('filter[actorName][contains]')]).toEqual(['delete', 'Finance', 'sam']);
    });

    await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.getByLabelText('Search paths')).toHaveValue('');
    expect(screen.queryByRole('button', { name: 'Clear filters' })).toBeNull();
  });

  it('opens the event with its statement, seconds in the tenant time zone and the original record', async () => {
    stub();
    render(<App initialPath="/auditor" />);
    await userEvent.click(await screen.findByText('Tried to rename the file'));

    const drawer = await screen.findByRole('dialog', { name: 'Event details' });
    expect(await within(drawer).findByText('sam.roe tried to rename the file budget.xlsx.')).toBeInTheDocument();
    expect(within(drawer).getByText('4 Jul 2026, 09:47:53')).toBeInTheDocument();
    expect(within(drawer).getByText('excel.exe')).toBeInTheDocument();
    expect(within(drawer).getByText('501, 502')).toBeInTheDocument();
  });

  it('says so when the event has been removed by retention', async () => {
    stub({ detail: new Response(JSON.stringify({ code: 'not_found.event' }), { status: 404, headers: { 'Content-Type': 'application/json' } }) });
    render(<App initialPath="/auditor" />);
    await userEvent.click(await screen.findByText('Tried to rename the file'));
    expect(await screen.findByText('This event is no longer available')).toBeInTheDocument();
  });

  it('tells no servers, no events yet and no match apart', async () => {
    stub({ sources: [], events: [] });
    const first = render(<App initialPath="/auditor" />);
    expect(await screen.findByText('No file servers yet')).toBeInTheDocument();
    first.unmount();

    stub({ sources: [source({ lastEventAt: null })], events: [] });
    const second = render(<App initialPath="/auditor" />);
    expect(await screen.findByText('No file activity has been received from your file servers yet.')).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText('Search paths'), 'nowhere');
    expect(await screen.findByText('No records match the dates and filters.')).toBeInTheDocument();
    second.unmount();

    stub({ events: [] });
    render(<App initialPath="/auditor" />);
    expect(await screen.findByText('No records match the dates and filters.')).toBeInTheDocument();
  });

  it('is closed to a user without the permission or the licence', async () => {
    for (const who of [session([]), session(undefined, false)]) {
      const queries = stub({ who });
      const view = render(<App initialPath="/auditor" />);
      expect(await screen.findByText("You don't have access to this page")).toBeInTheDocument();
      expect(queries).toHaveLength(0);
      view.unmount();
    }
  });
});

describe('the rules of the report', () => {
  it('TC-AUDITOR-REPORT-RESULTS-05 writes the count, and an estimate as one', () => {
    expect([recordsLine(1, false), recordsLine(48213, false), recordsLine(250000, true)]).toEqual(['1 record', '48,213 records', 'About 250,000 records']);
  });

  it('holds a path search back until it can be answered', () => {
    expect(pathSearchError('', 366)).toBeNull();
    expect(pathSearchError('ab', 7)).toBe('Enter at least 3 characters to search paths.');
    expect(pathSearchError('abc', 32)).toBe('Choose a range of 31 days or less to search paths.');
    expect(pathSearchError('abc', 31)).toBeNull();
  });

  it('warns about a stopped server and about a gap inside the range only', () => {
    const range = { gte: '2026-07-01T00:00:00Z', lte: '2026-07-07T23:59:59Z' };
    const gap = (from: string, to: string) => source({ gaps: [{ from, to, reason: 'events_missed' }] });
    expect(sourceWarnings([source()], range, 'Europe/London')).toEqual([]);
    expect(sourceWarnings([source({ status: 'failed' })], range, 'Europe/London')).toEqual([
      'Collection from fs01.lab.lepide.test has stopped. Events after 4 Jul 2026, 09:47 may be missing.',
    ]);
    expect(sourceWarnings([gap('2026-07-02T08:00:00Z', '2026-07-02T09:00:00Z')], range, 'Europe/London')).toEqual([
      'Events from fs01.lab.lepide.test between 2 Jul 2026, 09:00 and 2 Jul 2026, 10:00 were not collected.',
    ]);
    expect(sourceWarnings([gap('2026-06-02T08:00:00Z', '2026-06-02T09:00:00Z')], range, 'Europe/London')).toEqual([]);
  });
});
