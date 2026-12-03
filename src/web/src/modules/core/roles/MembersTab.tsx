import {
  Button,
  Chip,
  ConfirmDialog,
  DataTable,
  Dropdown,
  EmptyState,
  IconButton,
  Modal,
  MultiSelect,
  Pager,
  Person,
  SelectField,
  SkeletonRows,
  TextField,
  fmtDateTime,
  focusFirstError,
  useToast,
  type Column,
  type MenuItem,
} from '@lepide/ds-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import { api, problemOf } from '../../../shared/api/client';
import { toTenantTime } from '../../../shared/time/tenantTime';
import { RowMenu } from '../../../shared/ui/RowMenu';
import { TYPE_LABELS, actionState, addUserErrors, givableRoles, isProductAdmin, removable, roleLabel, type Member, type MemberAction, type Role } from './roleRules';

const SORTS = [
  { value: 'displayName', label: 'Name, A to Z' },
  { value: '-displayName', label: 'Name, Z to A' },
  { value: '-addedAt', label: 'Added, newest first' },
  { value: 'addedAt', label: 'Added, oldest first' },
];
const TYPES = [
  { value: '', label: 'All types' },
  { value: 'local_user', label: 'Local user' },
  { value: 'directory_user', label: 'Directory user' },
  { value: 'directory_group', label: 'Directory group' },
];

function useDebounced(value: string, delay: number) {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setV(value), delay);
    return () => window.clearTimeout(t);
  }, [value, delay]);
  return v;
}

export function useRoles() {
  return useQuery({
    queryKey: ['roles'],
    queryFn: async () => {
      const { data } = await api.GET('/api/v1/roles', { params: { query: { limit: 1000 } as never } });
      if (!data) throw new Error('Roles could not load.');
      return data.items;
    },
  });
}

/** The Members tab (settings-role-management.md §2.2 to §2.6). */
export function MembersTab({
  search,
  selected,
  onSelected,
  addOpen,
  onAddClose,
  removeOpen,
  onRemoveClose,
  onCount,
  onRemovable,
}: {
  search: string;
  selected: string[];
  onSelected: (ids: string[]) => void;
  addOpen: boolean;
  onAddClose: () => void;
  removeOpen: boolean;
  onRemoveClose: () => void;
  onCount: (n: number) => void;
  onRemovable: (n: number) => void;
}) {
  const session = useCurrentSession();
  const toast = useToast();
  const queryClient = useQueryClient();
  const zone = session.settings.timeZone;
  const roles = useRoles();
  const [sort, setSort] = useState('displayName');
  const [type, setType] = useState('');
  const [roleId, setRoleId] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const term = useDebounced(search.trim().length >= 2 ? search.trim() : '', 300);
  const [dialog, setDialog] = useState<{ action: MemberAction | 'temp'; member: Member; password?: string | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const canManage = session.permissions.includes('core.users.manage');
  const moduleNames = Object.fromEntries(session.modules.map((m) => [m.key, m.name]));

  useEffect(() => {
    setPage(1);
    onSelected([]);
  }, [term, sort, type, roleId]); // eslint-disable-line react-hooks/exhaustive-deps

  const list = useQuery({
    queryKey: ['members', term, sort, type, roleId, page, pageSize],
    queryFn: async () => {
      const query: Record<string, string | number> = { page, pageSize, sort };
      if (term) query.q = term;
      if (type) query['filter[type]'] = type;
      if (roleId) query['filter[roleId]'] = roleId;
      const { data } = await api.GET('/api/v1/role-assignments', { params: { query: query as never } });
      if (!data) throw new Error('Members could not load.');
      return data;
    },
  });

  useEffect(() => {
    if (list.data) onCount(list.data.total);
  }, [list.data, onCount]);

  const allRoles = roles.data ?? [];
  const rows = list.data?.items ?? [];
  const reload = () => queryClient.invalidateQueries({ queryKey: ['members'] });

  async function run(action: MemberAction, member: Member) {
    setBusy(true);
    try {
      const path = { params: { path: { id: member.userId } } };
      if (action === 'reset-password') {
        const r = await api.POST('/api/v1/users/{id}/reset-password', path);
        if (r.data) {
          setDialog({ action: 'temp', member, password: r.data.temporaryPassword });
          return;
        }

        throw problemOf(r.error, r.response);
      }

      const r =
        action === 'reset-mfa'
          ? await api.POST('/api/v1/users/{id}/reset-mfa', path)
          : action === 'unlock'
            ? await api.POST('/api/v1/users/{id}/unlock', path)
            : await api.PATCH('/api/v1/users/{id}', { ...path, body: { displayName: null, status: member.status === 'disabled' ? 'active' : 'disabled', version: member.version } });
      if (!r.response.ok) throw problemOf(r.error, r.response);
      const message: Record<string, string> = {
        'reset-mfa': 'Two-factor authentication reset',
        unlock: `${member.displayName} unlocked`,
        toggle: member.status === 'disabled' ? `${member.displayName} enabled` : `${member.displayName} disabled`,
      };
      toast({ variant: 'success', message: message[action] ?? 'Done' });
      setDialog(null);
      await reload();
    } catch (e) {
      const problem = e as { detail?: string };
      toast({ variant: 'error', title: 'Not saved', message: problem.detail ?? 'Something went wrong. Try again.' });
    } finally {
      setBusy(false);
    }
  }

  function menuFor(member: Member): MenuItem[] {
    const item = (action: MemberAction, label: string, onSelect: () => void, danger = false): MenuItem[] => {
      const state = actionState(action, member, session, allRoles);
      return state.shown ? [{ label, onSelect, danger, disabled: !!state.reason, reason: state.reason }] : [];
    };
    return [
      ...item('change-role', 'Change role', () => setDialog({ action: 'change-role', member })),
      ...item('reset-password', 'Reset password', () => setDialog({ action: 'reset-password', member })),
      ...item('reset-mfa', 'Reset two-factor authentication', () => setDialog({ action: 'reset-mfa', member })),
      ...item('unlock', 'Unlock', () => void run('unlock', member)),
      ...item('toggle', member.status === 'disabled' ? 'Enable' : 'Disable', () =>
        member.status === 'disabled' ? void run('toggle', member) : setDialog({ action: 'toggle', member }),
      ),
      ...item('remove', 'Remove', () => setDialog({ action: 'remove', member }), true),
    ];
  }

  const columns: Column<Member>[] = [
    {
      key: 'displayName',
      header: 'Members',
      minWidth: 240,
      value: (m) => m.displayName,
      render: (m) => (
        <span className="row">
          <Person name={m.displayName} />
          {m.status === 'disabled' && <Chip>Disabled</Chip>}
          {m.status === 'locked' && <Chip tone="warn">Locked</Chip>}
          {m.builtIn && <Chip tone="brand">Built-in</Chip>}
          {m.throughGroups.length > 0 && <Chip tone="flat">{`Through ${m.throughGroups[0]}${m.throughGroups.length > 1 ? ` +${m.throughGroups.length - 1}` : ''}`}</Chip>}
        </span>
      ),
    },
    { key: 'login', header: 'Logon ID', value: (m) => m.login },
    { key: 'domain', header: 'Domain', value: (m) => m.domain ?? '—' },
    { key: 'addedAt', header: 'Added on', value: (m) => fmtDateTime(toTenantTime(m.addedAt, zone)) },
    { key: 'type', header: 'Type', value: (m) => TYPE_LABELS[m.type] ?? m.type },
    { key: 'role', header: 'Role', value: (m) => roleLabel(m, moduleNames) },
  ];

  const selectedRows = rows.filter((r) => selected.includes(r.id));
  const removableRows = selectedRows.filter((r) => removable(r, session, allRoles));
  useEffect(() => onRemovable(removableRows.length), [removableRows.length, onRemovable]);
  const removeTargets = dialog?.action === 'remove' ? [dialog.member] : removeOpen ? removableRows : [];

  async function removeMembers() {
    setBusy(true);
    try {
      const r = await api.POST('/api/v1/role-assignments/remove', { body: { ids: removeTargets.map((m) => m.id) } });
      if (!r.data) throw problemOf(r.error, r.response);
      const failed = r.data.results.filter((x) => x.status === 'failed');
      const done = r.data.results.length - failed.length;
      if (failed.length === 0) {
        toast({ variant: 'success', message: removeTargets.length === 1 ? `${removeTargets[0]!.displayName} removed` : `${done} members removed` });
      } else {
        toast({
          variant: 'warning',
          message: `${done} of ${r.data.results.length} members removed. ${failed.length} failed.`,
          actions: [{ label: 'View details', onClick: () => toast({ variant: 'info', message: failed.map((f) => f.error?.detail ?? '').join(' ') }) }],
        });
      }

      setDialog(null);
      onRemoveClose();
      onSelected([]);
      if (rows.length === removeTargets.length && page > 1) setPage(page - 1);
      await reload();
    } catch (e) {
      toast({ variant: 'error', title: 'Not removed', message: (e as { detail?: string }).detail ?? 'Something went wrong. Try again.' });
    } finally {
      setBusy(false);
    }
  }

  const pages = list.data ? Math.max(1, Math.ceil(list.data.total / pageSize)) : 1;
  const name = dialog?.member.displayName ?? '';
  const first = name.split(/\s+/)[0] ?? name;
  const filteredOnly = !term && (type || roleId);

  if (list.isError || roles.isError) {
    return <EmptyState tone="error" title="Members couldn't load" message="Check your connection, then try again." action={<Button onClick={() => void list.refetch()}>Try again</Button>} />;
  }

  return (
    <>
      <div className="lf-card">
        <div className="row row--wrap">
          <span className="grow">{list.data ? `${list.data.totalIsEstimate ? 'About ' : ''}${list.data.total.toLocaleString('en-GB')} ${list.data.total === 1 ? 'member' : 'members'}` : 'Loading…'}</span>
          <Dropdown ariaLabel="Sort by" pill size="sm" value={sort} options={SORTS} onChange={setSort} />
          <Dropdown ariaLabel="Type" pill size="sm" value={type} options={TYPES} onChange={setType} />
          <Dropdown ariaLabel="Role" pill size="sm" value={roleId} options={[{ value: '', label: 'All roles' }, ...allRoles.map((r) => ({ value: r.id, label: r.name }))]} onChange={setRoleId} />
        </div>
        {list.data ? (
          <DataTable
            columns={columns}
            rows={rows}
            rowKey={(m) => m.id}
            pager={false}
            flat
            filtered
            selectable={canManage ? 'multi' : undefined}
            selected={selected}
            onSelectedChange={onSelected}
            noResults={filteredOnly ? 'No members match these filters.' : `No members match "${term}".`}
            rowActions={
              canManage
                ? (m) => <RowMenu label={`Actions for ${m.displayName}`} items={menuFor(m)} />
                : undefined
            }
          />
        ) : (
          <SkeletonRows rows={6} cols={6} />
        )}
        {list.data && list.data.total > 0 && (
          <Pager
            total={list.data.total}
            noun={['member', 'members']}
            page={page}
            pages={pages}
            size={pageSize}
            sizes={[10, 25, 50, 100]}
            onPage={(p) => {
              setPage(p);
              onSelected([]);
            }}
            onSize={(s) => {
              setPageSize(s);
              setPage(1);
            }}
          />
        )}
      </div>

      <AddUserDialog open={addOpen} onClose={onAddClose} roles={givableRoles(allRoles, session)} onAdded={reload} />
      {dialog?.action === 'change-role' && <ChangeRoleDialog member={dialog.member} roles={givableRoles(allRoles, session)} onClose={() => setDialog(null)} onChanged={reload} />}
      {dialog?.action === 'temp' && <TemporaryPasswordDialog name={name} password={dialog.password ?? null} onClose={() => setDialog(null)} />}
      <ConfirmDialog
        open={dialog?.action === 'reset-password'}
        onClose={() => setDialog(null)}
        onConfirm={() => void run('reset-password', dialog!.member)}
        busy={busy}
        destructive={false}
        title={`Reset password for ${name}?`}
        message={`${first} is signed out everywhere and must sign in with a new temporary password.`}
        confirmLabel="Reset password"
      />
      <ConfirmDialog
        open={dialog?.action === 'reset-mfa'}
        onClose={() => setDialog(null)}
        onConfirm={() => void run('reset-mfa', dialog!.member)}
        busy={busy}
        title={`Reset two-factor authentication for ${name}?`}
        message={`${first} is signed out and sets up an authenticator app again at the next sign-in.`}
        confirmLabel="Reset two-factor authentication"
      />
      <ConfirmDialog
        open={dialog?.action === 'toggle'}
        onClose={() => setDialog(null)}
        onConfirm={() => void run('toggle', dialog!.member)}
        busy={busy}
        title={`Disable ${name}?`}
        message={`${first} is signed out and can't sign in until the account is enabled again.`}
        confirmLabel="Disable user"
      />
      <ConfirmDialog
        open={dialog?.action === 'remove' || (removeOpen && removeTargets.length > 0)}
        onClose={() => {
          setDialog(null);
          onRemoveClose();
        }}
        onConfirm={() => void removeMembers()}
        busy={busy}
        title={removeTargets.length === 1 ? `Remove ${removeTargets[0]!.displayName}?` : `Remove ${removeTargets.length} members?`}
        message={
          <>
            They lose access to the console at once. Reports, dashboards and subscriptions they own are transferred to you.
            {dialog?.action !== 'remove' && selectedRows.length > removableRows.length && (
              <>
                <br />
                {`${selectedRows.length - removableRows.length} selected ${selectedRows.length - removableRows.length === 1 ? "row can't" : "rows can't"} be removed and ${selectedRows.length - removableRows.length === 1 ? 'is' : 'are'} left as ${selectedRows.length - removableRows.length === 1 ? 'it is' : 'they are'}.`}
              </>
            )}
          </>
        }
        confirmLabel={removeTargets.length === 1 ? 'Remove member' : 'Remove members'}
      />
    </>
  );
}

/** Add local user (§2.3), then the temporary-password view. */
function AddUserDialog({ open, onClose, roles, onAdded }: { open: boolean; onClose: () => void; roles: Role[]; onAdded: () => Promise<unknown> }) {
  const session = useCurrentSession();
  const toast = useToast();
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [roleId, setRoleId] = useState('');
  const [modules, setModules] = useState<string[]>([]);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<{ password: string | null; reactivated: boolean; repeated: boolean } | null>(null);
  const idempotencyKey = useMemo(() => (open ? crypto.randomUUID() : ''), [open]);
  const role = roles.find((r) => r.id === roleId);
  const moduleOptions = session.modules.filter((m) => m.licensed).map((m) => ({ value: m.key, label: m.name }));

  useEffect(() => {
    if (open) {
      setName('');
      setEmail('');
      setRoleId('');
      setModules([]);
      setErrors({});
      setDone(null);
    }
  }, [open]);

  async function submit() {
    const found = addUserErrors({ displayName: name, email, role, modules });
    setErrors(found);
    if (Object.keys(found).length) {
      focusFirstError();
      return;
    }

    setBusy(true);
    try {
      const r = await api.POST('/api/v1/users', {
        headers: { 'Idempotency-Key': idempotencyKey },
        body: { displayName: name.trim(), email: email.trim(), roleId, scope: isProductAdmin(role) ? { modules } : null, signInMethod: 'password' },
      });
      if (r.data) {
        await onAdded();
        setDone({ password: r.data.temporaryPassword ?? null, reactivated: !!r.data.reactivated, repeated: !!r.data.secretAlreadyReturned });
        return;
      }

      const problem = problemOf(r.error, r.response);
      if (problem.errors) {
        setErrors(Object.fromEntries(Object.entries(problem.errors).map(([k, v]) => [k, v[0] ?? ''])));
        focusFirstError();
      } else {
        toast({ variant: 'error', title: 'Not saved', message: problem.detail ?? 'Something went wrong. Try again.' });
      }
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <TemporaryPasswordDialog
        name={name.trim()}
        password={done.password}
        reactivated={done.reactivated}
        repeated={done.repeated}
        onClose={onClose}
      />
    );
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      icon="user"
      title="Add local user"
      subtitle="A local user signs in with an email address and a password kept by Lepide."
      onSubmit={() => void submit()}
      footer={
        <>
          <Button type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" loading={busy}>
            Add user
          </Button>
        </>
      }
    >
      <TextField label="Full name" value={name} maxLength={100} error={errors.displayName} onChange={(v) => (setName(v), setErrors((e) => ({ ...e, displayName: '' })))} />
      <TextField label="Email" type="email" value={email} maxLength={254} error={errors.email} onChange={(v) => (setEmail(v), setErrors((e) => ({ ...e, email: '' })))} />
      <SelectField
        label="Role"
        placeholder="Select"
        value={roleId}
        options={roles.map((r) => ({ value: r.id, label: r.name }))}
        error={errors.roleId}
        onChange={(v) => (setRoleId(v), setErrors((e) => ({ ...e, roleId: '' })))}
      />
      {isProductAdmin(role) && (
        <MultiSelect label="Modules" value={modules} options={moduleOptions} selectAll error={errors.scope} onChange={(v) => (setModules(v), setErrors((e) => ({ ...e, scope: '' })))} />
      )}
    </Modal>
  );
}

/** The temporary-password view (§2.3), also shown after Reset password. */
function TemporaryPasswordDialog({
  name,
  password,
  reactivated = false,
  repeated = false,
  onClose,
}: {
  name: string;
  password: string | null;
  reactivated?: boolean;
  repeated?: boolean;
  onClose: () => void;
}) {
  const toast = useToast();
  const first = name.split(/\s+/)[0] ?? name;
  return (
    <Modal open onClose={onClose} size="sm" icon="key" title="Temporary password" footer={<Button variant="primary" onClick={onClose}>Close</Button>}>
      {repeated || !password ? (
        <p>{`${name} was added, but the temporary password can't be shown again. Use Reset password to create a new one.`}</p>
      ) : (
        <>
          <p>
            {reactivated ? `${name}'s earlier account was restored. ` : ''}
            {`Give this password to ${name}. It works for 72 hours and is not shown again. ${first} chooses a new password and sets up two-factor authentication at the first sign-in.`}
          </p>
          <div className="row">
            <code>{password}</code>
            <IconButton
              icon="copy"
              label="Copy password"
              onClick={() => {
                void navigator.clipboard?.writeText(password);
                toast({ variant: 'success', message: 'Password copied' });
              }}
            />
          </div>
        </>
      )}
    </Modal>
  );
}

/** Change role (§2.5). */
function ChangeRoleDialog({ member, roles, onClose, onChanged }: { member: Member; roles: Role[]; onClose: () => void; onChanged: () => Promise<unknown> }) {
  const session = useCurrentSession();
  const toast = useToast();
  const [roleId, setRoleId] = useState(member.role.id);
  const [modules, setModules] = useState<string[]>([...(member.scope?.modules ?? [])]);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const role = roles.find((r) => r.id === roleId);
  const changed = roleId !== member.role.id || modules.join(',') !== (member.scope?.modules ?? []).join(',');

  async function submit() {
    if (isProductAdmin(role) && modules.length === 0) {
      setErrors({ scope: 'Select at least one module.' });
      focusFirstError();
      return;
    }

    setBusy(true);
    try {
      const r = await api.PATCH('/api/v1/role-assignments/{id}', {
        params: { path: { id: member.id } },
        body: { roleId, scope: isProductAdmin(role) ? { modules } : null, version: member.version },
      });
      if (r.data) {
        await onChanged();
        toast({ variant: 'success', title: 'Role changed', message: `${member.displayName} is now ${role?.name ?? r.data.role.name}. The change takes effect within a minute.` });
        onClose();
        return;
      }

      const problem = problemOf(r.error, r.response);
      toast({
        variant: 'error',
        title: 'Not saved',
        message: problem.code === 'conflict.version' ? 'Someone else changed this. Reload to see the latest version.' : (problem.detail ?? 'Something went wrong. Try again.'),
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onClose={onClose}
      size="sm"
      icon="users"
      title="Change role"
      subtitle={member.displayName}
      onSubmit={() => void submit()}
      footer={
        <>
          <Button type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" disabled={!changed} loading={busy}>
            Change role
          </Button>
        </>
      }
    >
      <SelectField label="Role" value={roleId} options={roles.map((r) => ({ value: r.id, label: r.name }))} onChange={setRoleId} />
      {isProductAdmin(role) && (
        <MultiSelect
          label="Modules"
          value={modules}
          options={session.modules.filter((m) => m.licensed).map((m) => ({ value: m.key, label: m.name }))}
          selectAll
          error={errors.scope}
          onChange={setModules}
        />
      )}
    </Modal>
  );
}
