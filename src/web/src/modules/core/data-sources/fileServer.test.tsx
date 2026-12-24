import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from '../../../app/App';
import type { Session } from '../../../shared/session/session';
import type { FileServerSource, Member, UserGroup } from './dataSourcesApi';
import {
  AGENT_STATUS,
  AUDITING_STATUS,
  actionsState,
  addOnce,
  bufferLimitError,
  bulkReport,
  finishedUpdates,
  certificateExpiring,
  countsLine,
  dataSourceTiles,
  fileServerErrors,
  groupRows,
  matchesTile,
  needsPolling,
  ruleErrors,
  ruleUsers,
  tileDescription,
  userGroupErrors,
  type FileServerForm,
  type RuleForm,
} from './fileServerRules';

const ADMIN = [
  'core.data_sources.view',
  'core.data_sources.manage',
  'core.collectors.view',
  'core.collectors.manage',
  'core.file_auditing.view',
  'core.file_auditing.manage',
  'core.identities.view',
  'core.settings.view',
];
const AUDITOR = ['core.data_sources.view', 'core.collectors.view', 'core.file_auditing.view', 'core.identities.view', 'core.settings.view'];

function session(permissions: string[], profile: 'self_hosted' | 'saas' = 'self_hosted'): Session {
  return {
    user: { id: '00000000-0000-4000-8000-000000000001', displayName: 'Ann Lee', login: 'ann.lee@corp.example.com', email: null, kind: 'local', builtIn: false, recoveryCodesLeft: 10 },
    tenant: { id: '00000000-0000-4000-8000-000000000002', name: 'Example Ltd' },
    roles: [],
    permissions: ['core.home.view', ...permissions],
    modules: [],
    features: [],
    licence: { status: 'active', validTo: null, graceEndsOn: null, daysRemaining: null, readOnly: false, overMetrics: [] },
    deployment: { profile, primaryTenant: true, multiTenant: false },
    settings: { organisationName: 'Example Ltd', timeZone: 'Europe/London', dashboardRefreshMinutes: 15, aiEnabled: false, idleTimeoutMinutes: 30 },
    session: { expiresAt: null, secondFactorVerifiedAt: null },
    csrfToken: 'token',
    productVersion: '1.0.0',
  };
}

type Handler = unknown | ((request: Request) => unknown);

/** Answers the app's requests from a table of "METHOD /path" (query ignored) → body, a function of the request, or a Response. */
function stubApi(table: Record<string, Handler>, who: Session = session(ADMIN)) {
  const calls: Request[] = [];
  vi.stubGlobal('fetch', async (input: Request) => {
    calls.push(input);
    const url = new URL(input.url);
    const key = `${input.method} ${url.pathname}`;
    if (key === 'GET /api/v1/session') return json(who);
    const handler = key in table ? table[key] : undefined;
    if (handler === undefined) return json({ code: 'not_found', detail: `No stub for ${key}` }, 404);
    const value = typeof handler === 'function' ? await (handler as (r: Request) => unknown)(input) : handler;
    return value instanceof Response ? value : json(value);
  });
  return calls;
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

afterEach(() => vi.unstubAllGlobals());

const KINDS = (over: Partial<{ ad: object; fs: object }> = {}) => ({
  kinds: [
    { kind: 'active_directory', available: true, licensed: true, configured: 2, failed: 1, degraded: 0, ...over.ad },
    { kind: 'windows_file_server', available: true, licensed: true, configured: 0, failed: 0, degraded: 0, ...over.fs },
    { kind: 'entra_id', available: false, licensed: true, configured: 0, failed: 0, degraded: 0 },
    { kind: 'microsoft_365', available: false, licensed: true, configured: 0, failed: 0, degraded: 0 },
  ],
});

function server(over: Partial<FileServerSource['fileServer']> = {}, id = 'fs-1', host = 'fs01.lab.lepide.test'): FileServerSource {
  return {
    id,
    kind: 'windows_file_server',
    name: host,
    status: 'healthy',
    statusDetail: null,
    collector: { id: 'c-1', name: 'FS01', status: 'online' },
    lastEventAt: null,
    lastBatchAt: '2026-12-15T09:30:00Z',
    version: 1,
    fileServer: {
      host,
      mode: 'local',
      domainOrWorkgroup: 'lab.lepide.test',
      agentStatus: 'installed',
      agentStatusDetail: null,
      auditingStatus: 'running',
      nativeAuditing: 'enabled',
      nativeAuditingDetail: null,
      policy: { id: 'p-all', name: 'Audit all' },
      osVersion: 'Windows Server 2022',
      agentVersion: '1.0.0',
      account: null,
      shareCount: 3,
      enrolmentTokenExpiresAt: null,
      ...over,
    },
  };
}

// ---- Add data source ----

describe('Add data source (settings-add-data-source.md)', () => {
  it('TC-SETTINGS-ADD-DATA-SOURCE-02 writes the tile description', () => {
    expect(tileDescription({ configured: 2, failed: 1 })).toBe('2 configured · 1 failed');
    expect(tileDescription({ configured: 3, failed: 0 })).toBe('3 configured');
    expect(tileDescription({ configured: 0, failed: 0 })).toBe('Not configured yet');
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-01 and 05 show only available, licensed on-premises kinds', () => {
    expect(dataSourceTiles(KINDS().kinds).map((t) => t.label)).toEqual(['Active Directory', 'File server']);
    expect(dataSourceTiles(KINDS({ fs: { available: false } }).kinds).map((t) => t.label)).toEqual(['Active Directory']);
    expect(dataSourceTiles(KINDS({ ad: { licensed: false } }).kinds).map((t) => t.label)).toEqual(['File server']);
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-04 searches the title and second line', () => {
    expect(matchesTile({ label: 'File server', description: 'Not configured yet' }, 'SERV')).toBe(true);
    expect(matchesTile({ label: 'Active Directory', description: '2 configured' }, 'serv')).toBe(false);
    expect(matchesTile({ label: 'Active Directory', description: '2 configured' }, 'configured')).toBe(true);
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-01, 02 and 04 render the tiles and the search', async () => {
    stubApi({ 'GET /api/v1/data-sources/summary': KINDS() });
    render(<App initialPath="/settings/add-data-source" />);

    expect(await screen.findByText('2 configured · 1 failed')).toBeInTheDocument();
    expect(screen.getByText('Not configured yet')).toBeInTheDocument();
    expect(screen.queryByText('Components')).not.toBeInTheDocument();
    expect(screen.queryByText('Added components')).not.toBeInTheDocument();

    await userEvent.type(screen.getByRole('searchbox', { name: 'Search data sources' }), 'serv');
    expect(screen.queryByText('Active Directory')).not.toBeInTheDocument();
    expect(screen.getByText('File server')).toBeInTheDocument();

    await userEvent.clear(screen.getByRole('searchbox', { name: 'Search data sources' }));
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search data sources' }), 'zzz');
    expect(screen.getByText('No data sources match "zzz".')).toBeInTheDocument();
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-06 shows nothing to show and the error with Try again', async () => {
    stubApi({ 'GET /api/v1/data-sources/summary': KINDS({ ad: { licensed: false }, fs: { licensed: false } }) });
    const { unmount } = render(<App initialPath="/settings/add-data-source" />);
    expect(await screen.findByText('No data sources are available')).toBeInTheDocument();
    expect(screen.getByText('Your licence does not include a data source.')).toBeInTheDocument();
    unmount();
    vi.unstubAllGlobals();

    let attempts = 0;
    stubApi({ 'GET /api/v1/data-sources/summary': () => (++attempts === 1 ? json({ detail: 'boom' }, 500) : KINDS()) });
    render(<App initialPath="/settings/add-data-source" />);
    expect(await screen.findByText('Data sources could not be loaded')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('2 configured · 1 failed')).toBeInTheDocument();
  });
});

// ---- File servers ----

describe('File servers (settings-add-data-source-file-server.md)', () => {
  const form = (over: Partial<FileServerForm>): FileServerForm => ({
    host: 'fs01.lab.lepide.test',
    mode: 'new',
    collectorId: '',
    account: '',
    password: '',
    policyId: 'p-all',
    startNow: true,
    ...over,
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-03 gives the field errors of §2.4', () => {
    expect(fileServerErrors(form({ host: '' }), [])).toEqual({ host: "Enter the file server's name or IP address." });
    expect(fileServerErrors(form({ host: 'FS01.lab.lepide.test' }), ['fs01.lab.lepide.test'])).toEqual({ host: 'This file server is already added.' });
    expect(fileServerErrors(form({ mode: 'existing' }), [])).toEqual({
      collectorId: 'Choose a collector.',
      account: 'Enter the account as user@domain or DOMAIN\\user.',
      password: 'Enter the password.',
    });
    expect(fileServerErrors(form({ mode: 'existing', collectorId: 'c', account: 'FS01\\admin', password: 'x' }), [])).toEqual({
      account: 'Use a domain account. A file server in a workgroup needs its own collector.',
    });
    expect(fileServerErrors(form({ mode: 'existing', collectorId: 'c', account: 'LAB\\svc-files', password: 'x' }), [])).toEqual({});
    expect(fileServerErrors(form({ host: '198.51.100.20' }), [])).toEqual({});
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-04 enables the actions with a selection, Modify with exactly one', () => {
    expect(actionsState(0)).toEqual({ enabled: false, modifyEnabled: false, hint: 'Select one or more file servers.' });
    expect(actionsState(1)).toEqual({ enabled: true, modifyEnabled: true, hint: '1 selected' });
    expect(actionsState(2)).toEqual({ enabled: true, modifyEnabled: false, hint: '2 selected' });
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-09 has a word and tone for every status', () => {
    expect(Object.fromEntries(Object.entries(AGENT_STATUS).map(([k, v]) => [k, v.word]))).toEqual({
      not_installed: 'Not installed',
      enrolling: 'In progress',
      installed: 'Installed',
      offline: 'Offline',
      updating: 'In progress',
      update_failed: 'Failed',
    });
    expect(Object.values(AUDITING_STATUS).map((v) => v.word)).toEqual(['Configuring', 'Running', 'Degraded', 'Failed', 'Stopped']);
    expect(AGENT_STATUS.offline.tone).toBe('bad');
    expect(AUDITING_STATUS.degraded.tone).toBe('warn');
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-05 counts a skipped row as neither success nor failure', () => {
    const rows = [server({}, 'a', 'a.lab.lepide.test'), server({}, 'b', 'b.lab.lepide.test'), server({ auditingStatus: 'stopped' }, 'c', 'c.lab.lepide.test')];
    const report = bulkReport('stop', rows, [
      { id: 'a', status: 'succeeded', error: null },
      { id: 'b', status: 'succeeded', error: null },
      { id: 'c', status: 'failed', error: 'conflict.state' },
    ]);
    expect(report.variant).toBe('success');
    expect(report.message).toBe('Auditing stopped on 2 file servers');
    expect(report.lines[2]).toEqual({ host: 'c.lab.lepide.test', outcome: 'skipped', reason: 'Already stopped' });

    const mixed = bulkReport('start', rows, [
      { id: 'a', status: 'succeeded', error: null },
      { id: 'b', status: 'failed', error: 'failed' },
    ]);
    expect(mixed).toMatchObject({ variant: 'warning', message: '1 of 2 file servers started. 1 failed.' });
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-07 names why an agent was not asked to update', () => {
    const rows = [server({}, 'a', 'a.lab.lepide.test'), server({ agentStatus: 'offline' }, 'b', 'b.lab.lepide.test'), server({ agentStatus: 'not_installed' }, 'c', 'c.lab.lepide.test'), server({}, 'd', 'd.lab.lepide.test')];
    const skipped = (id: string, detail: string) => ({ id, status: 'failed' as const, error: 'conflict.state', detail });
    const report = bulkReport('update_agent', rows, [
      skipped('a', 'The collector is already up to date.'),
      skipped('b', 'The collector is offline.'),
      skipped('c', 'No agent is installed'),
      { id: 'd', status: 'succeeded', error: null },
    ]);
    expect(report.message).toBe('Agent update started on 1 file server');
    expect(report.lines.map((l) => l.reason)).toEqual(['Already up to date', 'The collector is offline', 'No agent is installed', null]);

    const damaged = bulkReport('update_agent', [rows[0]!], [{ id: 'a', status: 'failed', error: 'not_found.collector_installer', detail: 'The collector installer is not on this server.' }]);
    expect(damaged).toMatchObject({ variant: 'warning', lines: [{ outcome: 'failed', reason: 'The collector installer is not on this server.' }] });
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-07 tells only of updates that ended here', () => {
    const before = [server({ agentStatus: 'updating' }, 'a', 'a.lab.lepide.test'), server({ agentStatus: 'updating' }, 'b', 'b.lab.lepide.test'), server({ agentStatus: 'updating' }, 'c', 'c.lab.lepide.test'), server({}, 'd')];
    const after = [server({}, 'a', 'a.lab.lepide.test'), server({ agentStatus: 'update_failed', agentStatusDetail: 'Refused.' }, 'b', 'b.lab.lepide.test'), server({ agentStatus: 'updating' }, 'c', 'c.lab.lepide.test'), server({}, 'd')];
    expect(finishedUpdates(before, after)).toEqual([
      { host: 'a.lab.lepide.test', failed: null },
      { host: 'b.lab.lepide.test', failed: 'Refused.' },
    ]);
    expect(finishedUpdates([], after)).toEqual([]);
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-14 polls only while a row is in progress or configuring', () => {
    expect(needsPolling([server()])).toBe(false);
    expect(needsPolling([server(), server({ agentStatus: 'enrolling' })])).toBe(true);
    expect(needsPolling([server({ auditingStatus: 'configuring' })])).toBe(true);
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-10 writes the last 24 hours line', () => {
    expect(countsLine({ read: 12400, droppedFixed: 9100, droppedByPolicy: 2950 })).toBe('Read 12,400 · dropped by fixed rules 9,100 · dropped by your rules 2,950');
    expect(countsLine(null)).toBe('No report from the collector yet');
  });

  const fileServerApi = (rows: FileServerSource[]) => ({
    'GET /api/v1/data-sources': { items: rows, total: rows.length },
    'GET /api/v1/collectors': { items: [], total: 0 },
    'GET /api/v1/file-audit-policies': { items: [{ id: 'p-all', name: 'Audit all', builtIn: true, description: null, ruleCount: 1, fileServers: [], version: 1 }], total: 1 },
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-14 shows the first-use state with the actions disabled', async () => {
    stubApi(fileServerApi([]));
    render(<App initialPath="/settings/add-data-source/file-server" />);
    expect(await screen.findByText('No file servers yet')).toBeInTheDocument();
    expect(screen.getByText('Select one or more file servers.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start auditing' })).toBeDisabled();
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-04 and 09 render the rows, their statuses and the actions with a selection', async () => {
    stubApi(fileServerApi([server(), server({ agentStatus: 'offline', auditingStatus: 'failed' }, 'fs-2', 'fs02.lab.lepide.test')]));
    render(<App initialPath="/settings/add-data-source/file-server" />);

    expect(await screen.findByText('fs02.lab.lepide.test')).toBeInTheDocument();
    expect(screen.getByText('2 file servers')).toBeInTheDocument();
    expect(screen.getByText('Offline')).toBeInTheDocument();
    expect(screen.getByText('Running')).toBeInTheDocument();

    const boxes = screen.getAllByRole('checkbox');
    await userEvent.click(boxes[boxes.length - 1]!);
    expect(screen.getByText('1 selected')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Modify file server' })).toBeEnabled();
    await userEvent.click(boxes[boxes.length - 2]!);
    expect(screen.getByRole('button', { name: 'Modify file server' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Stop auditing' })).toBeEnabled();
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-10 opens the details drawer', async () => {
    stubApi({
      ...fileServerApi([server()]),
      'GET /api/v1/data-sources/fs-1/health': {
        status: 'degraded',
        statusDetail: null,
        lastEventAt: '2026-12-15T09:00:00Z',
        lastBatchAt: '2026-12-15T09:30:00Z',
        counts24h: { read: 12400, droppedFixed: 9100, droppedByPolicy: 2950 },
        openEvents: [{ id: 'e', kind: 'native_auditing_incomplete', severity: 'warning', detail: 'Native auditing is incomplete on Finance.', raisedAt: '2026-12-15T08:00:00Z' }],
        recentEvents: [],
        lastScans: [{ kind: 'permissions', status: 'succeeded', startedAt: null, finishedAt: '2026-12-15T07:00:00Z', counts: { resources: 40 } }],
      },
      'GET /api/v1/data-sources/fs-1/shares': {
        items: [
          { name: 'Finance', path: '\\\\fs01.lab.lepide.test\\Finance', localPath: 'D:\\Finance' },
          { name: 'HR', path: '\\\\fs01.lab.lepide.test\\HR', localPath: 'D:\\HR' },
          { name: 'Public', path: '\\\\fs01.lab.lepide.test\\Public', localPath: 'D:\\Public' },
        ],
        total: 3,
      },
    });
    render(<App initialPath="/settings/add-data-source/file-server?open=fs-1" />);

    const drawer = await screen.findByRole('dialog');
    expect(await within(drawer).findByText('Read 12,400 · dropped by fixed rules 9,100 · dropped by your rules 2,950')).toBeInTheDocument();
    expect(within(drawer).getByText('Native auditing is incomplete on Finance.')).toBeInTheDocument();
    expect(within(drawer).getByText('\\\\fs01.lab.lepide.test\\HR')).toBeInTheDocument();
    expect(within(drawer).getByText('Windows Server 2022')).toBeInTheDocument();
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-03 keeps the dialog open with the errors and sends nothing', async () => {
    const calls = stubApi(fileServerApi([]));
    render(<App initialPath="/settings/add-data-source/file-server?add=1" />);
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Add file server' }));
    expect(await within(dialog).findByText("Enter the file server's name or IP address.")).toBeInTheDocument();
    expect(calls.some((c) => c.method === 'POST')).toBe(false);
  });

  const remote = () => server({ mode: 'remote', account: 'svc-files@lab.lepide.test' });
  const job = (result: unknown, status = 'succeeded', error: unknown = null) => ({ id: 'j-1', status, result, error });
  const openModify = async () => {
    const boxes = await screen.findAllByRole('checkbox');
    await userEvent.click(boxes[boxes.length - 1]!);
    await userEvent.click(screen.getByRole('button', { name: 'Modify file server' }));
    return screen.findByRole('dialog');
  };
  const modifyApi = (row: FileServerSource, more: Record<string, Handler> = {}) => ({
    ...fileServerApi([row]),
    'GET /api/v1/collectors': { items: [{ id: 'c-1', name: 'FS01', status: 'online', isCentral: true, capabilities: ['windows_file_server'], version: '1.0.0', latestVersion: '1.0.0' }], total: 1 },
    ...more,
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-08 saves a new password through the connection test and shows its error on the field', async () => {
    let failing = true;
    const calls = stubApi(
      modifyApi(remote(), {
        'PUT /api/v1/data-sources/fs-1/connection': () => json({ jobId: 'j-1' }, 202),
        'GET /api/v1/jobs/j-1': () =>
          failing
            ? job(null, 'failed', { status: 422, code: 'validation.failed', detail: 'The connection test did not pass.', errors: { password: ['fs01 rejected this account or password.'] } })
            : job({ dataSourceId: 'fs-1' }),
      }),
    );
    render(<App initialPath="/settings/add-data-source/file-server" />);
    const dialog = await openModify();
    await userEvent.type(within(dialog).getByLabelText('Password'), 'Lab-Only-1');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    expect(await within(dialog).findByText('fs01 rejected this account or password.')).toBeInTheDocument();

    failing = false;
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    expect(await screen.findByText('Changes saved')).toBeInTheDocument();
    const sent = calls.filter((c) => c.method === 'PUT');
    expect(sent).toHaveLength(2);
    expect(await sent[1]!.clone().json()).toEqual({ account: 'svc-files@lab.lepide.test', password: 'Lab-Only-1', collectorId: 'c-1', version: 1 });
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-08 opens Install agent when a remote file server gets its own collector', async () => {
    const calls = stubApi(
      modifyApi(remote(), {
        'POST /api/v1/collectors/enrolment-tokens': {
          id: 't', collectorId: 'c-9', token: 'x', expiresAt: '2026-12-16T09:00:00Z', installerUrl: '/api/v1/collectors/installer', installerFileName: 'LepideCollector.msi', installCommand: 'msiexec /i LepideCollector.msi',
        },
      }),
    );
    render(<App initialPath="/settings/add-data-source/file-server" />);
    const dialog = await openModify();
    await userEvent.click(within(dialog).getByRole('radio', { name: /Install a collector on this file server/ }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save changes' }));

    expect(await screen.findByText('msiexec /i LepideCollector.msi')).toBeInTheDocument();
    expect(screen.queryByText('Changes saved')).not.toBeInTheDocument();
    expect(calls.some((c) => c.method === 'PUT')).toBe(false);
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-08 downloads the installer under its own name, and says why when it cannot', async () => {
    let missing = true;
    stubApi(
      modifyApi(remote(), {
        'POST /api/v1/collectors/enrolment-tokens': {
          id: 't', collectorId: 'c-9', token: 'x', expiresAt: '2026-12-16T09:00:00Z', installerUrl: '/api/v1/collectors/installer', installerFileName: 'LepideCollector.msi', installCommand: 'msiexec /i LepideCollector.msi',
        },
        'GET /api/v1/collectors/installer': () =>
          missing ? json({ code: 'not_found.collector_installer', detail: 'The collector installer is not on this server.' }, 404) : new Response('msi', { headers: { 'Content-Type': 'application/octet-stream' } }),
      }),
    );
    const saved: string[] = [];
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: () => 'blob:installer', revokeObjectURL: () => undefined }));
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      saved.push(this.download);
    });
    render(<App initialPath="/settings/add-data-source/file-server" />);
    const dialog = await openModify();
    await userEvent.click(within(dialog).getByRole('radio', { name: /Install a collector on this file server/ }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    await screen.findByText('msiexec /i LepideCollector.msi');

    await userEvent.click(screen.getByRole('button', { name: 'Download installer' }));
    expect(await screen.findByText('The collector installer is not on this server.')).toBeInTheDocument();
    expect(saved).toEqual([]);

    missing = false;
    await userEvent.click(screen.getByRole('button', { name: 'Download installer' }));
    await vi.waitFor(() => expect(saved).toEqual(['LepideCollector.msi']));
    click.mockRestore();
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-08 tests what was typed, and asks for the password when changed details have none', async () => {
    const calls = stubApi(
      modifyApi(remote(), {
        'POST /api/v1/data-sources/test-connection': () => json({ jobId: 'j-1' }, 202),
        'POST /api/v1/data-sources/fs-1/test-connection': () => json({ jobId: 'j-1' }, 202),
        'GET /api/v1/jobs/j-1': job({ passed: true, checks: [{ status: 'passed', message: 'Found fs01.lab.lepide.test.' }] }),
      }),
    );
    render(<App initialPath="/settings/add-data-source/file-server" />);
    const dialog = await openModify();
    const test = within(dialog).getByRole('button', { name: 'Test connection' });
    await userEvent.click(test);
    expect(await within(dialog).findByText('Found fs01.lab.lepide.test.')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'POST').map((c) => new URL(c.url).pathname)).toEqual(['/api/v1/data-sources/fs-1/test-connection']);

    const account = within(dialog).getByLabelText('Account');
    await userEvent.clear(account);
    await userEvent.type(account, 'svc-new@lab.lepide.test');
    await userEvent.click(test);
    expect(await within(dialog).findByText('Enter the password to test the changed details.')).toBeInTheDocument();

    await userEvent.type(within(dialog).getByLabelText('Password'), 'Lab-Only-2');
    await userEvent.click(test);
    await waitFor(() => expect(calls.some((c) => new URL(c.url).pathname === '/api/v1/data-sources/test-connection')).toBe(true));
    const body = await calls.find((c) => new URL(c.url).pathname === '/api/v1/data-sources/test-connection')!.clone().json();
    expect(body).toEqual({ kind: 'windows_file_server', host: 'fs01.lab.lepide.test', collector: { mode: 'existing', id: 'c-1' }, account: 'svc-new@lab.lepide.test', password: 'Lab-Only-2' });
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-11 shows an Auditor no primary, no action items and no row menu', async () => {
    stubApi(fileServerApi([server()]), session(AUDITOR));
    render(<App initialPath="/settings/add-data-source/file-server" />);
    expect(await screen.findByText('fs01.lab.lepide.test')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add file server' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Start auditing' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Row actions' })).not.toBeInTheDocument();
  });
});

// ---- Audit rules and policies ----

describe('Audit rules and policies (settings-add-data-source-file-server-rules.md)', () => {
  const form = (over: Partial<RuleForm>): RuleForm => ({
    name: 'Finance only',
    policyId: 'p-1',
    action: 'include',
    paths: '',
    fileTypes: '',
    processes: '',
    operations: [],
    usersMode: 'all',
    userGroupIds: [],
    enabled: true,
    ...over,
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-RULES-04 gives the five error texts', () => {
    expect(ruleErrors(form({ name: '' }), []).name).toBe('Enter a name for the rule.');
    expect(ruleErrors(form({ paths: 'C:\\Data' }), []).paths).toBe('Each path must start with \\\\, for example \\\\fs01\\Finance\\*.');
    expect(ruleErrors(form({ fileTypes: 'a/b' }), []).fileTypes).toBe('Enter file name patterns such as *.tmp, separated by commas.');
    expect(ruleErrors(form({ usersMode: 'selected' }), []).userGroupIds).toBe('Choose at least one user group.');
    expect(ruleErrors(form({ action: 'exclude' }), []).paths).toBe(
      'An exclude rule needs at least one path, file type, process, operation or user group. Without one it would stop all auditing.',
    );
    expect(ruleErrors(form({ name: 'FINANCE ONLY' }), ['Finance only']).name).toBe('A rule with this name already exists.');
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-RULES-13 checks processes as file names, at most 50', () => {
    expect(ruleErrors(form({ action: 'exclude', processes: 'backup*.exe, MsMpEng.exe' }), [])).toEqual({});
    expect(ruleErrors(form({ processes: 'C:\\Tools\\backup.exe' }), []).processes).toBe('Enter program file names such as backup.exe, separated by commas.');
    expect(ruleErrors(form({ processes: Array.from({ length: 51 }, (_, i) => `p${i}.exe`).join(',') }), []).processes).toBe(
      'Enter program file names such as backup.exe, separated by commas.',
    );
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-RULES-12 shows two group names then +n', () => {
    expect(ruleUsers('all', [])).toEqual({ text: 'All users' });
    expect(ruleUsers('selected', [{ name: 'A' }, { name: 'B' }, { name: 'C' }, { name: 'D' }])).toEqual({ text: 'A, B +2', tip: 'C, D' });
  });

  const rulesApi = {
    'GET /api/v1/file-audit-rules': {
      items: [
        {
          id: 'r-1',
          name: 'Temporary files',
          builtIn: true,
          enabled: true,
          action: 'exclude',
          paths: [],
          fileTypes: ['~$*', '*.tmp'],
          operations: [],
          processes: [],
          usersMode: 'all',
          userGroups: [],
          policy: { id: 'p-all', name: 'Audit all' },
          summary: 'Exclude · All paths · ~$*, *.tmp · All operations',
          version: 1,
        },
      ],
      total: 1,
    },
    'GET /api/v1/file-audit-policies': { items: [{ id: 'p-all', name: 'Audit all', builtIn: true, description: 'Every event', ruleCount: 1, fileServers: [], version: 1 }], total: 1 },
    'GET /api/v1/file-audit-user-groups': { items: [], total: 0 },
    'GET /api/v1/data-sources': { items: [], total: 0 },
  };

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-RULES-01 shows the built-in rule with only Disable', async () => {
    stubApi(rulesApi);
    render(<App initialPath="/settings/add-data-source/file-server/rules" />);
    expect(await screen.findByText('Temporary files')).toBeInTheDocument();
    expect(screen.getByText('Built-in')).toBeInTheDocument();
    expect(screen.getByText('Enabled')).toBeInTheDocument();
    expect(screen.getByText('All users')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Row actions' }));
    expect(screen.getAllByRole('menuitem').map((m) => m.textContent)).toEqual(['Disable']);
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-RULES-02 switches views without leaving the page', async () => {
    stubApi(rulesApi);
    render(<App initialPath="/settings/add-data-source/file-server/rules" />);
    expect(await screen.findByRole('button', { name: 'Add rule' })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('tab', { name: 'Policies' }));
    expect(await screen.findByRole('button', { name: 'Add policy' })).toBeInTheDocument();
    expect(screen.getByText('Every event')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('tab', { name: 'Rules' }));
    expect(await screen.findByRole('button', { name: 'Add rule' })).toBeInTheDocument();
  });
});

// ---- User groups ----

describe('User groups (settings-add-data-source-file-server-users.md)', () => {
  const member = (i: number, over: Partial<Member> = {}): Member => ({
    identityId: `i-${i}`,
    name: `user${i}`,
    displayName: `User ${i}`,
    account: `LAB\\user${i}`,
    origin: 'lab.lepide.test',
    userType: 'domain_user',
    deleted: false,
    ...over,
  });
  const group = (id: string, name: string, size: number, rules = 0): UserGroup => ({
    id,
    name,
    description: `${name} description`,
    usedByRules: Array.from({ length: rules }, (_, i) => ({ id: `r${i}`, name: `Rule ${i}` })),
    members: Array.from({ length: size }, (_, i) => member(i)),
    version: 1,
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-USERS-10 lists only the matching users of a group whose name does not match', () => {
    const g = { ...group('g', 'Finance', 0), members: [member(1, { displayName: 'Ann Lee' }), member(2, { displayName: 'Bob Ray' })] };
    const { rows } = groupRows([g], 'ann', new Set(), 1);
    expect(rows.map((r) => r.type)).toEqual(['group', 'user']);
    expect(groupRows([g], 'zzz', new Set(), 1).groupCount).toBe(0);
    expect(groupRows([g], 'fin', new Set(), 1).rows).toHaveLength(3);
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-USERS-11 shows 50 users then "and n more", and 25 groups a page', () => {
    const big = groupRows([group('g', 'Big', 60)], '', new Set(), 1).rows;
    expect(big.filter((r) => r.type === 'user')).toHaveLength(50);
    expect(big.at(-1)).toMatchObject({ type: 'more', more: 10 });
    const many = Array.from({ length: 30 }, (_, i) => group(`g${i}`, `Group ${String(i).padStart(2, '0')}`, 1));
    expect(groupRows(many, '', new Set(), 1).rows.filter((r) => r.type === 'group')).toHaveLength(25);
    expect(groupRows(many, '', new Set(), 2).rows.filter((r) => r.type === 'group')).toHaveLength(5);
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-USERS-03 requires a name and a user', () => {
    expect(userGroupErrors({ name: '', description: '', members: [] }, [])).toEqual({ name: 'Enter a name for the group.', members: 'Add at least one user.' });
    expect(userGroupErrors({ name: 'Finance', description: '', members: [] }, [])).toEqual({ members: 'Add at least one user.' });
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-USERS-05 adds a picked user once', () => {
    expect(addOnce([member(1)], [member(1), member(2), member(2)]).map((m) => m.identityId)).toEqual(['i-1', 'i-2']);
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-USERS-01 and 02 render group and user rows and collapse a group', async () => {
    stubApi({ 'GET /api/v1/file-audit-user-groups': { items: [group('a', 'Auditors', 3), group('f', 'Finance', 4, 2)], total: 2 } });
    render(<App initialPath="/settings/add-data-source/file-server/users" />);
    expect(await screen.findByText('(Users: 4, Rules: 2)')).toBeInTheDocument();
    expect(screen.getByText('(Users: 3, Rules: 0)')).toBeInTheDocument();
    expect(screen.getAllByText('LAB\\user0')).toHaveLength(2);

    await userEvent.click(screen.getByRole('button', { name: 'Collapse Finance' }));
    expect(screen.getAllByText('LAB\\user0')).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Expand Finance' })).toBeInTheDocument();
  });
});

// ---- General settings ----

describe('General settings (settings-add-data-source-file-server-general.md)', () => {
  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-GENERAL-03 accepts only whole numbers from 1 to 500', () => {
    expect(bufferLimitError(0)).toBe('Enter a whole number from 1 to 500.');
    expect(bufferLimitError(501)).toBe('Enter a whole number from 1 to 500.');
    expect(bufferLimitError(2.5)).toBe('Enter a whole number from 1 to 500.');
    expect(bufferLimitError('')).toBe('Enter a whole number from 1 to 500.');
    expect(bufferLimitError(20)).toBeNull();
  });

  it('marks a certificate expiring with 30 days or fewer left', () => {
    expect(certificateExpiring('2027-01-10T00:00:00Z', new Date('2026-12-15T00:00:00Z'))).toBe(true);
    expect(certificateExpiring('2027-06-01T00:00:00Z', new Date('2026-12-15T00:00:00Z'))).toBe(false);
  });

  const generalApi = {
    'GET /api/v1/collectors/connection-info': {
      serverAddress: 'https://lepide.corp.example.com',
      host: 'lepide.corp.example.com',
      port: 443,
      direction: 'outbound',
      security: 'mtls',
      serverCertificateThumbprint: 'AB',
      serverCertificateNotAfter: '2030-01-01T00:00:00Z',
    },
    'GET /api/v1/settings/core.collectors.settings': { key: 'core.collectors.settings', value: { bufferLimitGb: 10, autoUpdate: false }, default: null, version: 3 },
  };

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-GENERAL-01 shows the five connection values and no input', async () => {
    stubApi(generalApi);
    render(<App initialPath="/settings/add-data-source/file-server/general" />);
    expect(await screen.findByText('https://lepide.corp.example.com')).toBeInTheDocument();
    expect(screen.getByText('443')).toBeInTheDocument();
    expect(screen.getByText('Outbound from the collector')).toBeInTheDocument();
    expect(screen.getByText('HTTPS, with a certificate on both sides')).toBeInTheDocument();
    expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Open Application URL' })).toBeInTheDocument();
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-GENERAL-02 and 05 show the form from the query and Cancel restores it', async () => {
    stubApi(generalApi);
    render(<App initialPath="/settings/add-data-source/file-server/general?section=settings" />);
    const field = await screen.findByRole('textbox', { name: /Local buffer limit/ });
    expect(field).toHaveValue('10');
    fireEvent.change(field, { target: { value: '30' } });
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeEnabled();
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(field).toHaveValue('10'));
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-GENERAL-09 shows the error, then the content after Try again', async () => {
    let attempts = 0;
    stubApi({ ...generalApi, 'GET /api/v1/collectors/connection-info': () => (++attempts === 1 ? json({}, 500) : generalApi['GET /api/v1/collectors/connection-info']) });
    render(<App initialPath="/settings/add-data-source/file-server/general" />);
    expect(await screen.findByText('General settings could not be loaded')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('https://lepide.corp.example.com')).toBeInTheDocument();
  });

  it('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-GENERAL-10 has no Open Application URL in SaaS', async () => {
    stubApi(generalApi, session(ADMIN, 'saas'));
    render(<App initialPath="/settings/add-data-source/file-server/general" />);
    expect(await screen.findByText('https://lepide.corp.example.com')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Open Application URL' })).not.toBeInTheDocument();
  });
});
