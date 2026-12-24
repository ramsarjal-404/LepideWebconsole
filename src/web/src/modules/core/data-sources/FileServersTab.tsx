import {
  Banner,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  DataTable,
  Drawer,
  EmptyState,
  IconButton,
  KeyValues,
  Modal,
  PasswordField,
  RadioGroup,
  SelectField,
  TextField,
  ToneTag,
  focusFirstError,
  fmtDateTime,
  useToast,
  type Column,
} from '@lepide/ds-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router';
import { RowMenu } from '../../../shared/ui/RowMenu';
import {
  ProblemError,
  download,
  fileServers,
  get,
  list,
  post,
  put,
  patch,
  runJob,
  type BulkResult,
  type Collector,
  type ConnectionTest,
  type EnrolmentToken,
  type FileServerSource,
  type Health,
  type Policy,
  type Share,
} from './dataSourcesApi';
import { FileServerFrame, SectionIntro, usePermission } from './FileServerFrame';
import {
  AGENT_STATUS,
  AUDITING_STATUS,
  actionsState,
  agentTip,
  bulkReport,
  countsLine,
  fileServerErrors,
  finishedUpdates,
  needsPolling,
  skipReason,
  type BulkCommand,
  type BulkLine,
  type FileServerForm,
} from './fileServerRules';

const LIST_KEY = ['data-sources', 'windows_file_server'];

/** `/settings/add-data-source/file-server` (settings-add-data-source-file-server.md). */
export function FileServersTab() {
  const can = usePermission();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [params, setParams] = useSearchParams();
  const manage = can('core.data_sources.manage');
  const collectorsManage = can('core.collectors.manage');

  const servers = useQuery({
    queryKey: LIST_KEY,
    queryFn: fileServers,
    retry: false,
    refetchInterval: (q) => (q.state.data && needsPolling(q.state.data) ? 5000 : false),
  });
  const rows = useMemo(() => servers.data ?? [], [servers.data]);
  const shown = useRef<FileServerSource[]>([]);
  useEffect(() => {
    for (const { host, failed } of finishedUpdates(shown.current, rows)) {
      toast(failed ? { variant: 'error', title: `The agent on ${host} was not updated`, message: failed } : { variant: 'success', message: `The agent on ${host} is up to date` });
    }
    shown.current = rows;
  }, [rows, toast]);
  const [selected, setSelected] = useState<string[]>([]);
  const chosen = rows.filter((r) => selected.includes(r.id));
  const state = actionsState(chosen.length);

  const [dialog, setDialog] = useState<null | { mode: 'add' } | { mode: 'modify'; row: FileServerSource }>(params.get('add') ? { mode: 'add' } : null);
  const [installFor, setInstallFor] = useState<FileServerSource[] | null>(null);
  const [confirm, setConfirm] = useState<null | { command: BulkCommand; rows: FileServerSource[] }>(null);
  const [report, setReport] = useState<BulkLine[] | null>(null);
  const [finishUninstall, setFinishUninstall] = useState(false);
  const [busy, setBusy] = useState(false);
  const openId = params.get('open');
  const open = rows.find((r) => r.id === openId) ?? null;

  const refresh = () => queryClient.invalidateQueries({ queryKey: LIST_KEY });
  const openDetails = (row: FileServerSource | null) => {
    const next = new URLSearchParams(params);
    if (row) next.set('open', row.id);
    else next.delete('open');
    setParams(next, { replace: true });
  };

  async function bulk(command: BulkCommand, targets: FileServerSource[]) {
    setBusy(true);
    try {
      const answer = await post<{ results: BulkResult[] }>('/api/v1/data-sources/bulk', { command, ids: targets.map((t) => t.id) });
      const result = bulkReport(command, targets, answer.results);
      toast({
        variant: result.variant,
        message: result.message,
        actions: result.lines.some((l) => l.outcome !== 'succeeded') ? [{ label: 'View details', onClick: () => setReport(result.lines) }] : undefined,
      });
      if (command === 'uninstall_agent' && result.lines.some((l) => l.outcome === 'succeeded')) setFinishUninstall(true);
      setSelected([]);
    } catch (e) {
      toast({ variant: 'error', title: 'Not done', message: e instanceof ProblemError ? e.message : 'Something went wrong. Try again.' });
    } finally {
      setBusy(false);
      setConfirm(null);
      void refresh();
    }
  }

  async function testConnection(row: FileServerSource) {
    try {
      const result = (await runJob(post<{ jobId: string }>(`/api/v1/data-sources/${row.id}/test-connection`))) as ConnectionTest;
      toast(
        result.passed
          ? { variant: 'success', message: `${row.fileServer.host} passed the connection test` }
          : { variant: 'warning', title: 'The connection test did not pass', message: result.checks.find((c) => c.status === 'failed')?.message ?? '' },
      );
    } catch (e) {
      toast({ variant: 'error', title: 'Test not run', message: e instanceof ProblemError ? e.message : 'Something went wrong. Try again.' });
    }
  }

  async function scan(row: FileServerSource) {
    try {
      await post(`/api/v1/data-sources/${row.id}/scan`, { kinds: ['structure', 'permissions'] });
      toast({ variant: 'success', message: `Scan started for ${row.fileServer.host}` });
    } catch (e) {
      const running = e instanceof ProblemError && e.problem.code === 'conflict.scan_running';
      toast({ variant: running ? 'info' : 'error', message: running ? 'A scan is already running.' : 'The scan could not start. Try again.' });
    }
  }

  const columns: Column<FileServerSource>[] = [
    {
      key: 'host',
      header: 'File server name or IP',
      value: (r) => r.fileServer.host,
      render: (r) => (
        <button type="button" className="link" onClick={() => openDetails(r)}>
          {r.fileServer.host}
        </button>
      ),
      sortable: true,
      filterable: true,
    },
    { key: 'domain', header: 'Domain or workgroup', value: (r) => r.fileServer.domainOrWorkgroup ?? '—', sortable: true, filterable: true },
    {
      key: 'agent',
      header: 'Agent status',
      value: (r) => AGENT_STATUS[r.fileServer.agentStatus].word,
      render: (r) => (
        <span data-tip={agentTip(r.fileServer, fmtDateTime)}>
          <ToneTag tone={AGENT_STATUS[r.fileServer.agentStatus].tone}>{AGENT_STATUS[r.fileServer.agentStatus].word}</ToneTag>
        </span>
      ),
      sortable: true,
      filterable: true,
    },
    {
      key: 'auditing',
      header: 'Auditing status',
      value: (r) => AUDITING_STATUS[r.fileServer.auditingStatus].word,
      render: (r) => (
        <span data-tip={r.statusDetail ?? undefined}>
          <ToneTag tone={AUDITING_STATUS[r.fileServer.auditingStatus].tone}>{AUDITING_STATUS[r.fileServer.auditingStatus].word}</ToneTag>
        </span>
      ),
      sortable: true,
      filterable: true,
    },
    { key: 'last', header: 'Last update', value: (r) => r.lastBatchAt ?? '', render: (r) => (r.lastBatchAt ? fmtDateTime(r.lastBatchAt) : '—'), sortable: true },
  ];

  const items: { command: BulkCommand | 'install' | 'modify'; label: string; show: boolean }[] = [
    { command: 'install', label: 'Install agent', show: collectorsManage },
    { command: 'uninstall_agent', label: 'Uninstall agent', show: collectorsManage },
    { command: 'start', label: 'Start auditing', show: manage },
    { command: 'stop', label: 'Stop auditing', show: manage },
    { command: 'update_agent', label: 'Update agent', show: collectorsManage },
    { command: 'modify', label: 'Modify file server', show: manage },
    { command: 'remove', label: 'Remove file servers', show: manage },
  ];

  function runAction(command: BulkCommand | 'install' | 'modify') {
    if (command === 'install') {
      setInstallFor(chosen.filter((r) => r.fileServer.agentStatus === 'not_installed' || r.fileServer.agentStatus === 'enrolling'));
    } else if (command === 'modify') {
      setDialog({ mode: 'modify', row: chosen[0]! });
    } else if (command === 'start' || command === 'update_agent') {
      void bulk(command, chosen);
    } else {
      setConfirm({ command, rows: chosen });
    }
  }

  const actionsCard = items.some((i) => i.show) && (
    <Card title="Actions">
      <div className="action-list" style={{ display: 'grid', gap: 8 }}>
        {items
          .filter((i) => i.show)
          .map((i) => {
            const disabled = i.command === 'modify' ? !state.modifyEnabled : !state.enabled;
            return (
              <span key={i.command} data-tip={i.command === 'modify' && state.enabled && disabled ? 'Select one file server' : undefined}>
                <Button disabled={disabled || busy} onClick={() => runAction(i.command)} style={{ width: '100%' }}>
                  {i.label}
                </Button>
              </span>
            );
          })}
      </div>
      <p className="lf-muted">{state.hint}</p>
    </Card>
  );

  let body;
  if (servers.isError) {
    body = (
      <EmptyState tone="error" title="File servers could not be loaded" message="Check your connection, then try again." action={<Button onClick={() => void servers.refetch()}>Try again</Button>} />
    );
  } else {
    body = (
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        noun={['file server', 'file servers']}
        defaultPageSize={10}
        loading={servers.isLoading}
        selectable={actionsCard ? 'multi' : undefined}
        selected={selected}
        onSelectedChange={setSelected}
        onRowOpen={(r) => openDetails(r)}
        rowActions={
          manage
            ? (r) => (
                <RowMenu
                  label="Row actions"
                  items={[
                    { label: 'Modify file server', onSelect: () => setDialog({ mode: 'modify', row: r }) },
                    { label: 'Test connection', onSelect: () => void testConnection(r) },
                    { label: 'Scan now', onSelect: () => void scan(r) },
                    { label: 'Remove file server', danger: true, onSelect: () => setConfirm({ command: 'remove', rows: [r] }) },
                  ]}
                />
              )
            : undefined
        }
        empty={
          <EmptyState
            title="No file servers yet"
            message="Add a Windows file server to collect its folders, permissions and file activity."
            action={manage ? <Button onClick={() => setDialog({ mode: 'add' })}>Add file server</Button> : undefined}
          />
        }
      />
    );
  }

  return (
    <FileServerFrame
      tab="servers"
      actions={
        <>
          <Button icon="refresh" loading={servers.isFetching && !servers.isLoading} onClick={() => void refresh()}>
            Refresh
          </Button>
          {manage && (
            <Button variant="primary" icon="plus" onClick={() => setDialog({ mode: 'add' })}>
              Add file server
            </Button>
          )}
        </>
      }
    >
      <SectionIntro title="All file servers" text="An overview of your file servers. Add or modify a file server here, and use the actions beside the list for the rest." />
      <div style={{ display: 'grid', gridTemplateColumns: actionsCard ? 'minmax(200px, 240px) 1fr' : '1fr', gap: 16, alignItems: 'start' }}>
        {actionsCard}
        <div style={{ minWidth: 0 }}>{body}</div>
      </div>

      {dialog && (
        <FileServerDialog
          modify={dialog.mode === 'modify' ? dialog.row : null}
          existing={rows.map((r) => r.fileServer.host)}
          onClose={() => setDialog(null)}
          onAdded={(row, installNow) => {
            void refresh();
            if (installNow && collectorsManage && row) setInstallFor([row]);
          }}
        />
      )}
      {installFor && <InstallAgentDialog rows={installFor} onClose={() => setInstallFor(null)} />}
      {confirm && <BulkConfirm command={confirm.command} rows={confirm.rows} busy={busy} onClose={() => setConfirm(null)} onConfirm={() => void bulk(confirm.command, confirm.rows)} />}
      <Modal open={!!report} onClose={() => setReport(null)} title="Details" size="sm" footer={<Button onClick={() => setReport(null)}>Close</Button>}>
        <ul className="plain-list">
          {report?.map((l) => (
            <li key={l.host}>
              <strong>{l.host}</strong> — {l.outcome === 'succeeded' ? 'Done' : l.outcome === 'skipped' ? `Skipped: ${l.reason}` : `Failed: ${l.reason}`}
            </li>
          ))}
        </ul>
      </Modal>
      <Modal open={finishUninstall} onClose={() => setFinishUninstall(false)} title="Finish on the file server" size="xs" footer={<Button onClick={() => setFinishUninstall(false)}>Close</Button>}>
        <p>
          On each file server, open Settings › Apps, choose Lepide Collector and select Uninstall, or run <code>msiexec /x LepideCollector-&lt;version&gt;-x64.msi /qn</code> from the
          folder that holds the installer.
        </p>
      </Modal>
      {open && <DetailsDrawer row={open} canModify={manage} onClose={() => openDetails(null)} onModify={() => setDialog({ mode: 'modify', row: open })} />}
    </FileServerFrame>
  );
}

const CONFIRM: Partial<Record<BulkCommand, { title: (n: number) => string; message: string; label: string; destructive: boolean }>> = {
  uninstall_agent: {
    title: (n) => `Uninstall the agent from ${n} file ${n === 1 ? 'server' : 'servers'}?`,
    message: 'Auditing stops on these file servers and their collectors can no longer connect to Lepide.',
    label: 'Uninstall agent',
    destructive: true,
  },
  stop: { title: (n) => `Stop auditing ${n} file ${n === 1 ? 'server' : 'servers'}?`, message: 'File activity that happens while auditing is stopped is not collected.', label: 'Stop auditing', destructive: false },
  remove: {
    title: (n) => `Remove ${n} file ${n === 1 ? 'server' : 'servers'}?`,
    message: 'Collection stops. Data already collected is kept until retention removes it. A collector installed for a removed file server is revoked.',
    label: 'Remove',
    destructive: true,
  },
};

function BulkConfirm({ command, rows, busy, onClose, onConfirm }: { command: BulkCommand; rows: FileServerSource[]; busy: boolean; onClose: () => void; onConfirm: () => void }) {
  const text = CONFIRM[command]!;
  const skipped = rows.filter((r) => skipReason(command, r)).length;
  return (
    <ConfirmDialog open onClose={onClose} onConfirm={onConfirm} title={text.title(rows.length)} message={text.message} confirmLabel={text.label} destructive={text.destructive} busy={busy}>
      {skipped > 0 && <p className="lf-muted">{skipped} of them will be skipped.</p>}
    </ConfirmDialog>
  );
}

// ---- Add and Modify (§2.4) ----

function FileServerDialog({
  modify,
  existing,
  onClose,
  onAdded,
}: {
  modify: FileServerSource | null;
  existing: string[];
  onClose: () => void;
  onAdded: (row: FileServerSource | null, installNow: boolean) => void;
}) {
  const toast = useToast();
  const policies = useQuery({ queryKey: ['file-audit-policies'], queryFn: () => list<Policy>('/api/v1/file-audit-policies') });
  const collectors = useQuery({ queryKey: ['collectors'], queryFn: () => list<Collector>('/api/v1/collectors') });
  const eligible = (collectors.data ?? []).filter((c) => c.status === 'online' && c.capabilities.includes('windows_file_server'));
  const [form, setForm] = useState<FileServerForm>(() => ({
    host: modify?.fileServer.host ?? '',
    mode: modify?.fileServer.mode === 'remote' ? 'existing' : 'new',
    collectorId: modify?.collector?.id ?? '',
    account: modify?.fileServer.account ?? '',
    password: '',
    policyId: modify?.fileServer.policy.id ?? '',
    startNow: true,
  }));
  const [errors, setErrors] = useState<Partial<Record<keyof FileServerForm, string>>>({});
  const [busy, setBusy] = useState(false);
  const [test, setTest] = useState<ConnectionTest | null>(null);
  const set = <K extends keyof FileServerForm>(key: K, value: FileServerForm[K]) => setForm((f) => ({ ...f, [key]: value }));

  useEffect(() => {
    if (!form.policyId && policies.data) {
      set('policyId', policies.data.find((p) => p.builtIn)?.id ?? policies.data[0]?.id ?? '');
    }
  }, [policies.data, form.policyId]);
  useEffect(() => {
    if (form.mode === 'existing' && !form.collectorId && eligible.length > 0) {
      set('collectorId', (eligible.find((c) => c.isCentral) ?? eligible[0]!).id);
    }
  }, [form.mode, form.collectorId, eligible]);

  function fail(e: unknown) {
    if (e instanceof ProblemError) {
      const p = e.problem;
      if (p.code === 'conflict.duplicate') {
        setErrors({ host: 'This file server is already added.' });
      } else if (p.errors) {
        setErrors(Object.fromEntries(Object.entries(p.errors).map(([k, v]) => [k === 'connection' ? 'account' : k === 'collector' ? 'collectorId' : k, v[0]])) as typeof errors);
      } else if (p.code === 'forbidden.licence_limit') {
        toast({ variant: 'error', title: 'Licence limit reached', message: p.detail ?? '' });
      } else {
        toast({ variant: 'error', title: modify ? 'Not saved' : 'Not added', message: p.detail ?? 'Something went wrong. Try again.' });
      }
    } else {
      toast({ variant: 'error', title: modify ? 'Not saved' : 'Not added', message: 'Something went wrong. Try again.' });
    }

    focusFirstError();
  }

  const connectionChanged =
    !!modify &&
    form.mode === 'existing' &&
    (modify.fileServer.mode !== 'remote' ||
      form.collectorId !== (modify.collector?.id ?? '') ||
      form.account.trim() !== (modify.fileServer.account ?? '') ||
      form.password !== '');

  async function submit() {
    const found = fileServerErrors(form, modify ? [] : existing, !!modify);
    setErrors(found);
    if (Object.keys(found).length > 0) {
      focusFirstError();
      return;
    }

    setBusy(true);
    try {
      if (modify) {
        if (connectionChanged) {
          await runJob(put<{ jobId: string }>(`/api/v1/data-sources/${modify.id}/connection`, { account: form.account.trim(), password: form.password || null, collectorId: form.collectorId, version: modify.version }));
        }

        if (form.policyId !== modify.fileServer.policy.id) {
          const current = await get<FileServerSource>(`/api/v1/data-sources/${modify.id}`);
          await patch(`/api/v1/data-sources/${modify.id}`, { policyId: form.policyId, version: current.version });
        }

        // A remote file server that gets its own collector changes over when that collector enrols, so nothing is saved yet.
        const installNow = form.mode === 'new' && modify.fileServer.mode === 'remote';
        if (installNow) {
          toast({ variant: 'info', title: 'Run the install command', message: 'The file server keeps its current collector until the new one connects.' });
        } else {
          toast({ variant: 'success', message: 'Changes saved' });
        }

        onAdded(modify, installNow);
        onClose();
        return;
      }

      const result = (await runJob(
        post<{ jobId: string }>('/api/v1/data-sources', {
          kind: 'windows_file_server',
          host: form.host.trim(),
          collector: form.mode === 'new' ? { mode: 'new', id: null } : { mode: 'existing', id: form.collectorId },
          account: form.mode === 'existing' ? form.account.trim() : null,
          password: form.mode === 'existing' ? form.password : null,
          policyId: form.policyId,
          startNow: form.startNow,
        }),
      )) as { dataSourceId?: string; id?: string } | null;
      const id = result?.dataSourceId ?? result?.id;
      const row = id ? await get<FileServerSource>(`/api/v1/data-sources/${id}`).catch(() => null) : null;
      if (form.mode === 'new') {
        toast({ variant: 'success', title: 'File server added', message: 'Run the install command on the file server to start collecting.' });
      } else {
        toast({ variant: 'success', title: 'File server added', message: 'Auditing starts after the first scan.' });
      }

      onAdded(row, form.mode === 'new');
      onClose();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  }

  async function runTest() {
    // The saved connection is tested with its saved password; anything typed is tested as typed, which needs the password.
    const saved = !!modify && !connectionChanged;
    const found = fileServerErrors(form, modify ? [] : existing, !!modify);
    if (modify && connectionChanged && !form.password) {
      found.password = 'Enter the password to test the changed details.';
    }

    setErrors(found);
    if (Object.keys(found).length > 0) {
      focusFirstError();
      return;
    }

    setBusy(true);
    setTest(null);
    try {
      const started = saved
        ? post<{ jobId: string }>(`/api/v1/data-sources/${modify.id}/test-connection`)
        : post<{ jobId: string }>('/api/v1/data-sources/test-connection', {
            kind: 'windows_file_server',
            host: form.host.trim(),
            collector: { mode: 'existing', id: form.collectorId },
            account: form.account.trim(),
            password: form.password,
          });
      setTest((await runJob(started)) as ConnectionTest);
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onClose={onClose}
      icon="server"
      title={modify ? 'Modify file server' : 'Add file server'}
      onSubmit={() => void submit()}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" loading={busy}>
            {modify ? 'Save changes' : 'Add file server'}
          </Button>
        </>
      }
    >
      <TextField label="File server name or IP" value={form.host} readOnly={!!modify} maxLength={255} error={errors.host} onChange={(v) => set('host', v)} />
      <RadioGroup
        name="collector-mode"
        ariaLabel="Collector"
        value={form.mode}
        onChange={(v) => set('mode', v as FileServerForm['mode'])}
        options={[
          { value: 'new', label: 'Install a collector on this file server (recommended)' },
          { value: 'existing', label: 'Use an existing collector' },
        ]}
      />
      {form.mode === 'new' ? (
        <Banner tone="info">{modify ? 'You get a command to run on the file server.' : 'After you add the file server you get a command to run on it.'} The collector reads the server locally, so no account is needed.</Banner>
      ) : (
        <>
          <SelectField label="Existing collector" value={form.collectorId} error={errors.collectorId} options={eligible.map((c) => ({ value: c.id, label: c.name }))} onChange={(v) => set('collectorId', v)} />
          <TextField label="Account" value={form.account} error={errors.account} onChange={(v) => set('account', v)} />
          <PasswordField
            label="Password"
            value={form.password}
            error={errors.password}
            help={modify ? 'Leave empty to keep the current password' : undefined}
            onChange={(v) => set('password', v)}
          />
          <Banner tone="info">
            Use a domain account that is a member of the Administrators group on the file server. If administrative shares are disabled there, it also needs Read on every audited share.
            From the collector's computer the file server must be reachable on file sharing (445), the RPC endpoint mapper (135) and the dynamic RPC range (49152–65535, the 'Remote Event
            Log Management' firewall rule group). A file server in a workgroup needs its own collector.
          </Banner>
          <Button onClick={() => void runTest()} disabled={busy}>
            Test connection
          </Button>
          {test && (
            <ul className="plain-list">
              {test.checks.map((c, i) => (
                <li key={i}>
                  <ToneTag tone={c.status === 'passed' ? 'good' : c.status === 'failed' ? 'bad' : c.status === 'warning' ? 'warn' : 'none'}>{c.status}</ToneTag> {c.message}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      <SelectField label="Audit policy" value={form.policyId} options={(policies.data ?? []).map((p) => ({ value: p.id, label: p.name }))} onChange={(v) => set('policyId', v)} />
      {!modify && <Checkbox label="Start auditing now" checked={form.startNow} onChange={(v) => set('startNow', v)} />}
    </Modal>
  );
}

// ---- Install agent (§2.5) ----

type InstallRow = { row: FileServerSource; token: EnrolmentToken | null; error: string | null };

function InstallAgentDialog({ rows, onClose }: { rows: FileServerSource[]; onClose: () => void }) {
  const toast = useToast();
  const [results, setResults] = useState<InstallRow[]>([]);
  const [downloading, setDownloading] = useState(false);
  const live = useQuery({ queryKey: LIST_KEY, queryFn: fileServers, refetchInterval: 5000 });

  async function downloadInstaller(token: EnrolmentToken) {
    setDownloading(true);
    try {
      await download(token.installerUrl, token.installerFileName);
    } catch (e) {
      toast({ variant: 'error', title: 'Installer not downloaded', message: e instanceof ProblemError ? e.message : 'Something went wrong. Try again.' });
    } finally {
      setDownloading(false);
    }
  }

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const done: InstallRow[] = [];
      for (const row of rows) {
        try {
          const token = await post<EnrolmentToken>('/api/v1/collectors/enrolment-tokens', { dataSourceId: row.id });
          done.push({ row, token, error: null });
        } catch (e) {
          done.push({ row, token: null, error: e instanceof ProblemError ? e.message : 'The command could not be created.' });
        }

        if (!cancelled) setResults([...done]);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [rows]);

  const statusOf = (r: InstallRow) => {
    if (r.error) return <ToneTag tone="bad">Failed</ToneTag>;
    const current = live.data?.find((d) => d.id === r.row.id);
    return current?.fileServer.agentStatus === 'installed' ? (
      <ToneTag tone="good">Installed</ToneTag>
    ) : (
      <span data-tip="Waiting for the collector">
        <ToneTag tone="info">In progress</ToneTag>
      </span>
    );
  };

  const first = results.find((r) => r.token)?.token;
  return (
    <Modal open onClose={onClose} icon="download" title="Install agent" footer={<Button onClick={onClose}>Close</Button>}>
      <p className="section-label">1. Download the installer</p>
      <p>
        <Button icon="download" onClick={() => first && void downloadInstaller(first)} disabled={!first || downloading}>
          Download installer
        </Button>{' '}
        <span className="lf-muted">{first?.installerFileName}</span>
      </p>
      <p className="section-label">2. Run the command on each file server, as an administrator</p>
      <DataTable
        pager={false}
        rows={results}
        rowKey={(r) => r.row.id}
        noun={['file server', 'file servers']}
        columns={[
          { key: 'host', header: 'File server', value: (r) => r.row.fileServer.host },
          {
            key: 'command',
            header: 'Command',
            render: (r) =>
              r.token ? (
                <span style={{ display: 'inline-flex', gap: 4, alignItems: 'center' }}>
                  <code>{r.token.installCommand}</code>
                  <IconButton
                    icon="copy"
                    label={`Copy the command for ${r.row.fileServer.host}`}
                    onClick={() => void navigator.clipboard?.writeText(r.token!.installCommand).then(() => toast({ variant: 'success', message: 'Command copied' }))}
                  />
                </span>
              ) : (
                (r.error ?? '…')
              ),
          },
          { key: 'status', header: 'Status', render: statusOf },
        ]}
      />
      {first && <p className="lf-muted">Each command works once and expires on {fmtDateTime(first.expiresAt)}. Run Install agent again for a new one.</p>}
    </Modal>
  );
}

// ---- Details (§2.6) ----

function DetailsDrawer({ row, canModify, onClose, onModify }: { row: FileServerSource; canModify: boolean; onClose: () => void; onModify: () => void }) {
  const health = useQuery({ queryKey: ['data-sources', row.id, 'health'], queryFn: () => get<Health>(`/api/v1/data-sources/${row.id}/health`) });
  const shares = useQuery({ queryKey: ['data-sources', row.id, 'shares'], queryFn: () => get<{ items: Share[]; total: number }>(`/api/v1/data-sources/${row.id}/shares`) });
  const queryClient = useQueryClient();
  const fs = row.fileServer;
  const native = fs.nativeAuditing === 'enabled' ? ['Enabled', 'good'] : fs.nativeAuditing === 'not_enabled' ? ['Not enabled', 'bad'] : ['Unknown', 'none'];
  const missing = fs.nativeAuditingDetail?.sharesWithoutAuditing ?? [];

  return (
    <Drawer
      open
      onClose={onClose}
      title={fs.host}
      footer={
        <>
          <Button onClick={onClose}>Close</Button>
          {canModify && (
            <Button variant="primary" onClick={onModify}>
              Modify file server
            </Button>
          )}
        </>
      }
    >
      <KeyValues
        items={[
          { label: 'File server', value: fs.host },
          { label: 'Domain or workgroup', value: fs.domainOrWorkgroup ?? '—' },
          { label: 'Operating system', value: fs.osVersion ?? '—' },
          { label: 'Collector', value: row.collector ? `${row.collector.name}${fs.agentVersion ? `, ${fs.agentVersion}` : ''}` : '—' },
          { label: 'Agent status', value: <ToneTag tone={AGENT_STATUS[fs.agentStatus].tone}>{AGENT_STATUS[fs.agentStatus].word}</ToneTag> },
          { label: 'Auditing status', value: <ToneTag tone={AUDITING_STATUS[fs.auditingStatus].tone}>{AUDITING_STATUS[fs.auditingStatus].word}</ToneTag> },
          { label: 'Audit policy', value: fs.policy.name },
          { label: 'Last event', value: health.data?.lastEventAt ? fmtDateTime(health.data.lastEventAt) : '—' },
          { label: 'Last update', value: row.lastBatchAt ? fmtDateTime(row.lastBatchAt) : '—' },
        ]}
      />
      <h4 className="section-label">Native auditing</h4>
      <p>
        <ToneTag tone={native[1] as 'good'}>{native[0]}</ToneTag>{' '}
        <Button
          onClick={() =>
            void post(`/api/v1/data-sources/${row.id}/native-auditing/check`).finally(() => void queryClient.invalidateQueries({ queryKey: LIST_KEY }))
          }
        >
          Check again
        </Button>
      </p>
      {missing.length > 0 && <p className="lf-muted">Shares without an auditing entry: {missing.join(', ')}</p>}
      <h4 className="section-label">Last 24 hours</h4>
      <p>{countsLine(health.data?.counts24h)}</p>
      <h4 className="section-label">Open issues</h4>
      {health.data && health.data.openEvents.length > 0 ? (
        <ul className="plain-list">
          {health.data.openEvents.map((e) => (
            <li key={e.id}>
              <ToneTag tone={e.severity === 'error' ? 'bad' : e.severity === 'warning' ? 'warn' : 'info'}>{e.severity}</ToneTag> {e.detail ?? e.kind}{' '}
              <span className="lf-muted">{fmtDateTime(e.raisedAt)}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p>None</p>
      )}
      <h4 className="section-label">Shares</h4>
      <ul className="plain-list">
        {shares.data?.items.slice(0, 50).map((s) => (
          <li key={s.path}>
            {s.name} <span className="lf-muted">{s.path}</span>
          </li>
        ))}
      </ul>
      {shares.data && shares.data.total > 50 && <p className="lf-muted">and {shares.data.total - 50} more</p>}
      <h4 className="section-label">Last scans</h4>
      <ul className="plain-list">
        {health.data?.lastScans.map((s) => (
          <li key={s.kind}>
            {s.kind}: {s.status}
            {s.finishedAt ? `, ${fmtDateTime(s.finishedAt)}` : ''}
            {s.counts ? ` · ${Object.entries(s.counts).map(([k, v]) => `${k} ${v.toLocaleString('en-GB')}`).join(', ')}` : ''}
          </li>
        ))}
      </ul>
    </Drawer>
  );
}

