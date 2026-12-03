import {
  Button,
  ConfirmDialog,
  DataTable,
  EmptyState,
  IconButton,
  Modal,
  SelectField,
  SkeletonRows,
  TextField,
  ToneTag,
  fmtDate,
  fmtDateTime,
  focusFirstError,
  useToast,
  type Column,
} from '@lepide/ds-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import { api, problemOf } from '../../../shared/api/client';
import { toTenantDate, toTenantTime } from '../../../shared/time/tenantTime';
import { useRoles } from './MembersTab';
import { givableRoles, type ApiKey } from './roleRules';

const EXPIRES = [
  { value: '30', label: '30 days' },
  { value: '90', label: '90 days' },
  { value: '365', label: '1 year' },
  { value: 'never', label: 'Never' },
];
const STATUS: Record<string, { label: string; tone: 'good' | 'bad' | 'none' }> = {
  active: { label: 'Active', tone: 'good' },
  expired: { label: 'Expired', tone: 'bad' },
  revoked: { label: 'Revoked', tone: 'none' },
};

/** The API keys tab (settings-role-management.md §2.8). */
export function ApiKeysTab({ search, createOpen, onCreate, onCreateClose, onCount }: { search: string; createOpen: boolean; onCreate: () => void; onCreateClose: () => void; onCount: (n: number) => void }) {
  const session = useCurrentSession();
  const toast = useToast();
  const queryClient = useQueryClient();
  const zone = session.settings.timeZone;
  const canManage = session.permissions.includes('core.api_keys.manage');
  const keys = useQuery({
    queryKey: ['api-keys'],
    queryFn: async () => {
      const { data } = await api.GET('/api/v1/api-keys');
      if (!data) throw new Error('API keys could not load.');
      return data.items;
    },
  });
  const [confirm, setConfirm] = useState<{ action: 'rotate' | 'revoke'; key: ApiKey } | null>(null);
  const [secret, setSecret] = useState<{ title: string; key: string | null } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (keys.data) onCount(keys.data.length);
  }, [keys.data, onCount]);

  const reload = () => queryClient.invalidateQueries({ queryKey: ['api-keys'] });

  async function act() {
    if (!confirm) return;
    setBusy(true);
    try {
      const path = { params: { path: { id: confirm.key.id } } };
      if (confirm.action === 'rotate') {
        const r = await api.POST('/api/v1/api-keys/{id}/rotate', path);
        if (!r.data) throw problemOf(r.error, r.response);
        setSecret({ title: 'New API key', key: r.data.key ?? null });
      } else {
        const r = await api.POST('/api/v1/api-keys/{id}/revoke', path);
        if (!r.response.ok) throw problemOf(r.error, r.response);
        toast({ variant: 'success', message: `${confirm.key.name} revoked` });
      }

      setConfirm(null);
      await reload();
    } catch (e) {
      toast({ variant: 'error', title: 'Not saved', message: (e as { detail?: string }).detail ?? 'Something went wrong. Try again.' });
    } finally {
      setBusy(false);
    }
  }

  if (keys.isError) {
    return <EmptyState tone="error" title="API keys couldn't load" message="Check your connection, then try again." action={<Button onClick={() => void keys.refetch()}>Try again</Button>} />;
  }

  const columns: Column<ApiKey>[] = [
    { key: 'name', header: 'Name', value: (k) => k.name },
    { key: 'prefix', header: 'Key', value: (k) => `lpk_…${k.prefix}…`, mono: true },
    { key: 'role', header: 'Role', value: (k) => k.role?.name ?? '—' },
    { key: 'createdBy', header: 'Created by', value: (k) => k.createdBy.displayName },
    { key: 'createdAt', header: 'Created on', value: (k) => k.createdAt, render: (k) => fmtDateTime(toTenantTime(k.createdAt, zone)) },
    {
      key: 'lastRotated',
      header: 'Last rotated by',
      value: (k) => (k.lastRotatedBy && k.lastRotatedAt ? `${k.lastRotatedBy.displayName}, ${fmtDate(toTenantDate(k.lastRotatedAt, zone))}` : '—'),
    },
    { key: 'expiresAt', header: 'Expires on', value: (k) => (k.expiresAt ? fmtDate(toTenantDate(k.expiresAt, zone)) : 'Never') },
    { key: 'lastUsedAt', header: 'Last used', value: (k) => (k.lastUsedAt ? fmtDateTime(toTenantTime(k.lastUsedAt, zone)) : 'Never') },
    {
      key: 'status',
      header: 'Status',
      value: (k) => STATUS[k.status]?.label ?? k.status,
      render: (k) => <ToneTag tone={STATUS[k.status]?.tone ?? 'none'}>{STATUS[k.status]?.label ?? k.status}</ToneTag>,
    },
  ];

  return (
    <>
      <div className="lf-card">
        {!keys.data ? (
          <SkeletonRows rows={4} cols={6} />
        ) : keys.data.length === 0 ? (
          <EmptyState
            icon="key"
            title="No API keys yet"
            message="Create a key to let another system call the Lepide API."
            action={canManage ? <Button variant="primary" icon="plus" onClick={onCreate}>Create API key</Button> : undefined}
          />
        ) : (
          <DataTable
            columns={columns}
            rows={keys.data}
            rowKey={(k) => k.id}
            search={search}
            noun={['API key', 'API keys']}
            defaultPageSize={10}
            flat
            initialSort={{ key: 'createdAt', dir: 'desc' }}
            noResults={`No API keys match "${search.trim()}".`}
            rowActions={
              canManage
                ? (k) =>
                    k.status === 'active' ? (
                      <span className="row">
                        <IconButton icon="refresh" label={`Rotate ${k.name}`} onClick={() => setConfirm({ action: 'rotate', key: k })} />
                        <IconButton icon="x" label={`Revoke ${k.name}`} onClick={() => setConfirm({ action: 'revoke', key: k })} />
                      </span>
                    ) : null
                : undefined
            }
          />
        )}
      </div>

      {createOpen && (
        <CreateKeyDialog
          onClose={onCreateClose}
          onCreated={async (key) => {
            onCreateClose();
            setSecret({ title: 'API key created', key });
            await reload();
          }}
        />
      )}
      {secret && <KeySecretDialog title={secret.title} secret={secret.key} onClose={() => setSecret(null)} />}
      <ConfirmDialog
        open={confirm?.action === 'rotate'}
        onClose={() => setConfirm(null)}
        onConfirm={() => void act()}
        busy={busy}
        destructive={false}
        title={`Rotate ${confirm?.key.name ?? ''}?`}
        message="A new key is created and the current one stops working at once. Update whatever uses it."
        confirmLabel="Rotate key"
      />
      <ConfirmDialog
        open={confirm?.action === 'revoke'}
        onClose={() => setConfirm(null)}
        onConfirm={() => void act()}
        busy={busy}
        title={`Revoke ${confirm?.key.name ?? ''}?`}
        message="Anything using this key stops working at once. This can't be undone."
        confirmLabel="Revoke key"
      />
    </>
  );
}

function CreateKeyDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (key: string | null) => Promise<void> }) {
  const session = useCurrentSession();
  const toast = useToast();
  const roles = useRoles();
  const [name, setName] = useState('');
  const [roleId, setRoleId] = useState('');
  const [expires, setExpires] = useState('365');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const idempotencyKey = useMemo(() => crypto.randomUUID(), []);

  async function submit() {
    const found: Record<string, string> = {};
    if (!name.trim() || name.trim().length > 100) found.name = 'Enter a name of 1 to 100 characters.';
    if (!roleId) found.roleId = 'Select a role.';
    setErrors(found);
    if (Object.keys(found).length) {
      focusFirstError();
      return;
    }

    setBusy(true);
    try {
      const r = await api.POST('/api/v1/api-keys', {
        headers: { 'Idempotency-Key': idempotencyKey },
        body: { name: name.trim(), roleId, expiresInDays: expires === 'never' ? null : Number(expires) },
      });
      if (r.data) {
        await onCreated(r.data.key ?? null);
        return;
      }

      const problem = problemOf(r.error, r.response);
      if (problem.errors) {
        setErrors(Object.fromEntries(Object.entries(problem.errors).map(([k, v]) => [k, v[0] ?? ''])));
        focusFirstError();
      } else {
        toast({
          variant: 'error',
          title: 'Not saved',
          message: problem.code === 'forbidden.role_exceeds_caller' ? "You can't give or change access that is greater than your own." : (problem.detail ?? 'Something went wrong. Try again.'),
        });
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onClose={onClose}
      size="sm"
      icon="key"
      title="Create API key"
      onSubmit={() => void submit()}
      footer={
        <>
          <Button type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" loading={busy}>
            Create API key
          </Button>
        </>
      }
    >
      <TextField label="Name" value={name} maxLength={100} error={errors.name} onChange={(v) => (setName(v), setErrors((e) => ({ ...e, name: '' })))} />
      <SelectField
        label="Role"
        help="The key can do what this role allows, except manage users, roles, keys and security settings, restore a backup, or approve, run or roll back actions."
        placeholder="Select"
        value={roleId}
        options={givableRoles(roles.data ?? [], session).map((r) => ({ value: r.id, label: r.name }))}
        error={errors.roleId}
        onChange={(v) => (setRoleId(v), setErrors((e) => ({ ...e, roleId: '' })))}
      />
      <SelectField label="Expires" value={expires} options={EXPIRES} onChange={setExpires} />
    </Modal>
  );
}

function KeySecretDialog({ title, secret, onClose }: { title: string; secret: string | null; onClose: () => void }) {
  const toast = useToast();
  return (
    <Modal open onClose={onClose} size="sm" icon="key" title={title} footer={<Button variant="primary" onClick={onClose}>Close</Button>}>
      {secret ? (
        <>
          <p>Copy this key now. It is not shown again.</p>
          <div className="row">
            <code className="grow" data-testid="api-key-secret">
              {secret}
            </code>
            <IconButton
              icon="copy"
              label="Copy key"
              onClick={() => {
                void navigator.clipboard?.writeText(secret);
                toast({ variant: 'success', message: 'API key copied' });
              }}
            />
          </div>
        </>
      ) : (
        <p>The key was created, but it can't be shown again. Revoke it and create another.</p>
      )}
    </Modal>
  );
}
