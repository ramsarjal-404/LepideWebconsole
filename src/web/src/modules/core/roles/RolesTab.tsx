import {
  Button,
  Checkbox,
  Chip,
  ConfirmDialog,
  DataTable,
  Dropdown,
  EmptyState,
  Field,
  IconButton,
  Modal,
  SkeletonRows,
  TextAreaField,
  TextField,
  focusFirstError,
  useToast,
  type Column,
} from '@lepide/ds-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import { api, problemOf } from '../../../shared/api/client';
import { useRoles } from './MembersTab';
import { givableRoles, type Permission, type Role } from './roleRules';

const HOME_VIEW = 'core.home.view';

/** Server messages a role save may answer with (§4). */
const ROLE_MESSAGES: Record<string, string> = {
  'forbidden.role_exceeds_caller': "You can't give or change access that is greater than your own.",
  'conflict.built_in_role': "Built-in roles can't be changed.",
  'conflict.role_in_use': "Remove the role's members first.",
  'conflict.version': 'Someone else changed this. Reload to see the latest version.',
};

/** The Roles tab (settings-role-management.md §2.7): a configuration list searched and paged in the browser. */
export function RolesTab({ search, addOpen, onAddClose, onCount }: { search: string; addOpen: boolean; onAddClose: () => void; onCount: (n: number) => void }) {
  const session = useCurrentSession();
  const toast = useToast();
  const queryClient = useQueryClient();
  const roles = useRoles();
  const permissions = useQuery({
    queryKey: ['permissions'],
    queryFn: async () => {
      const { data } = await api.GET('/api/v1/permissions');
      if (!data) throw new Error('Permissions could not load.');
      return data.items;
    },
  });
  const [open, setOpen] = useState<Role | null>(null);
  const [removing, setRemoving] = useState<Role | null>(null);
  const [busy, setBusy] = useState(false);
  const canManage = session.permissions.includes('core.roles.manage');

  useEffect(() => {
    if (roles.data) onCount(roles.data.length);
  }, [roles.data, onCount]);

  const reload = () => Promise.all([queryClient.invalidateQueries({ queryKey: ['roles'] }), queryClient.invalidateQueries({ queryKey: ['members'] })]);

  async function remove() {
    if (!removing) return;
    setBusy(true);
    try {
      const r = await api.DELETE('/api/v1/roles/{id}', { params: { path: { id: removing.id } } });
      if (!r.response.ok) {
        const problem = problemOf(r.error, r.response);
        toast({ variant: 'error', title: 'Not removed', message: problem.detail ?? ROLE_MESSAGES[problem.code ?? ''] ?? 'Something went wrong. Try again.' });
        return;
      }

      toast({ variant: 'success', message: `${removing.name} removed` });
      setRemoving(null);
      await reload();
    } finally {
      setBusy(false);
    }
  }

  if (roles.isError || permissions.isError) {
    return (
      <EmptyState
        tone="error"
        title="Roles couldn't load"
        message="Check your connection, then try again."
        action={<Button onClick={() => void Promise.all([roles.refetch(), permissions.refetch()])}>Try again</Button>}
      />
    );
  }

  const columns: Column<Role>[] = [
    {
      key: 'name',
      header: 'Role',
      value: (r) => r.name,
      render: (r) => (
        <button type="button" className="lf-link" onClick={() => setOpen(r)}>
          {r.name}
        </button>
      ),
    },
    { key: 'description', header: 'Description', value: (r) => r.description, title: (r) => r.description },
    { key: 'type', header: 'Type', value: (r) => (r.builtIn ? 'Built-in' : 'Custom') },
    { key: 'members', header: 'Members', value: (r) => r.memberCount, align: 'right' },
  ];

  return (
    <>
      <div className="lf-card">
        {roles.data && permissions.data ? (
          <DataTable
            columns={columns}
            rows={roles.data}
            rowKey={(r) => r.id}
            search={search}
            noun={['role', 'roles']}
            defaultPageSize={10}
            flat
            noResults={`No roles match "${search.trim()}".`}
            rowActions={
              canManage
                ? (r) =>
                    r.builtIn ? null : (
                      <span className="row">
                        <IconButton icon="edit" label={`Edit ${r.name}`} onClick={() => setOpen(r)} />
                        <IconButton
                          icon="trash"
                          label={`Remove ${r.name}`}
                          disabled={r.memberCount > 0}
                          data-tip={r.memberCount > 0 ? `Remove its ${r.memberCount} ${r.memberCount === 1 ? 'member' : 'members'} first.` : undefined}
                          onClick={() => setRemoving(r)}
                        />
                      </span>
                    )
                : undefined
            }
          />
        ) : (
          <SkeletonRows rows={5} cols={4} />
        )}
      </div>

      {permissions.data && (addOpen || open) && (
        <RoleDialog
          role={addOpen ? null : open}
          readOnly={!addOpen && (!canManage || !!open?.builtIn)}
          roles={roles.data ?? []}
          permissions={permissions.data}
          onClose={() => {
            setOpen(null);
            onAddClose();
          }}
          onSaved={reload}
        />
      )}
      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(null)}
        onConfirm={() => void remove()}
        busy={busy}
        title={`Remove the role ${removing?.name ?? ''}?`}
        message="This can't be undone."
        confirmLabel="Remove role"
      />
    </>
  );
}

/** Add, edit or view a role (§2.7). */
function RoleDialog({
  role,
  readOnly,
  roles,
  permissions,
  onClose,
  onSaved,
}: {
  role: Role | null;
  readOnly: boolean;
  roles: Role[];
  permissions: Permission[];
  onClose: () => void;
  onSaved: () => Promise<unknown>;
}) {
  const session = useCurrentSession();
  const toast = useToast();
  const [name, setName] = useState(role?.name ?? '');
  const [description, setDescription] = useState(role?.description ?? '');
  const [copyFrom, setCopyFrom] = useState('');
  const [keys, setKeys] = useState<Set<string>>(() => new Set((role?.permissionKeys ?? []).filter((k) => k !== HOME_VIEW)));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const held = useMemo(() => new Set(session.permissions), [session.permissions]);
  const moduleNames: Record<string, string> = { core: 'Core', ...Object.fromEntries(session.modules.map((m) => [m.key, m.name])) };
  const groups = useMemo(() => {
    const map = new Map<string, Permission[]>();
    for (const p of permissions) {
      if (p.key === HOME_VIEW) continue;
      map.set(p.module, [...(map.get(p.module) ?? []), p]);
    }

    return [...map.entries()];
  }, [permissions]);
  const title = readOnly ? 'View role' : role ? 'Edit role' : 'Add role';
  // A permission the user does not hold can't be ticked; one already on the role stays and can be unticked.
  const tickable = (p: Permission) => !readOnly && (held.has(p.key) || keys.has(p.key));

  function toggle(key: string, on: boolean) {
    setKeys((current) => {
      const next = new Set(current);
      if (on) next.add(key);
      else next.delete(key);
      return next;
    });
    setErrors((e) => ({ ...e, permissionKeys: '' }));
  }

  async function submit() {
    if (readOnly) return;
    const found: Record<string, string> = {};
    if (!name.trim() || name.trim().length > 100) found.name = 'Enter a name of 1 to 100 characters.';
    else if (roles.some((r) => r.id !== role?.id && r.name.toLowerCase() === name.trim().toLowerCase())) found.name = 'A role with this name already exists.';
    if (description.length > 500) found.description = 'Use at most 500 characters.';
    if (keys.size === 0) found.permissionKeys = 'Select at least one permission.';
    setErrors(found);
    if (Object.keys(found).length) {
      focusFirstError();
      return;
    }

    setBusy(true);
    try {
      const body = { name: name.trim(), description: description.trim(), permissionKeys: [...keys], version: role?.version ?? null };
      const r = role ? await api.PUT('/api/v1/roles/{id}', { params: { path: { id: role.id } }, body }) : await api.POST('/api/v1/roles', { body });
      if (r.data) {
        await onSaved();
        toast({ variant: 'success', title: role ? 'Role saved' : 'Role added', message: 'Members have the change within a minute.' });
        onClose();
        return;
      }

      const problem = problemOf(r.error, r.response);
      if (problem.errors) {
        setErrors(Object.fromEntries(Object.entries(problem.errors).map(([k, v]) => [k, v[0] ?? ''])));
        focusFirstError();
      } else {
        toast({ variant: 'error', title: 'Not saved', message: ROLE_MESSAGES[problem.code ?? ''] ?? problem.detail ?? 'Something went wrong. Try again.' });
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onClose={onClose}
      size="md"
      icon="shield"
      title={title}
      subtitle={role?.name}
      onSubmit={() => void submit()}
      footer={
        readOnly ? (
          <Button type="button" variant="primary" onClick={onClose}>
            Close
          </Button>
        ) : (
          <>
            <Button type="button" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={busy}>
              {role ? 'Save role' : 'Add role'}
            </Button>
          </>
        )
      }
    >
      <TextField label="Name" value={name} maxLength={100} disabled={readOnly} error={errors.name} onChange={(v) => (setName(v), setErrors((e) => ({ ...e, name: '' })))} />
      <TextAreaField label="Description" value={description} maxLength={500} disabled={readOnly} error={errors.description} onChange={setDescription} />
      {!role && (
        <Field label="Copy permissions from" htmlFor="copy-from">
          <Dropdown
            id="copy-from"
            clearable
            placeholder="None"
            value={copyFrom}
            options={givableRoles(roles, session).map((r) => ({ value: r.id, label: r.name }))}
            onChange={(v) => {
              setCopyFrom(v);
              const source = roles.find((r) => r.id === v);
              if (source) setKeys(new Set(source.permissionKeys.filter((k) => k !== HOME_VIEW)));
            }}
          />
        </Field>
      )}
      <Field label="Permissions" error={errors.permissionKeys}>
        <div className="stack">
          {groups.map(([module, items]) => {
            const able = items.filter(tickable);
            const ticked = items.filter((p) => keys.has(p.key)).length;
            return (
              <div key={module} className="stack">
                <div className="row">
                  <span className="section-label grow">{moduleNames[module] ?? module}</span>
                  {!readOnly && (
                    <Checkbox
                      label="Select all"
                      ariaLabel={`Select all ${moduleNames[module] ?? module} permissions`}
                      checked={ticked > 0 && able.every((p) => keys.has(p.key))}
                      indeterminate={ticked > 0 && !able.every((p) => keys.has(p.key))}
                      disabled={able.length === 0}
                      onChange={(on) => able.forEach((p) => toggle(p.key, on && held.has(p.key)))}
                    />
                  )}
                </div>
                {items.map((p) => (
                  <span key={p.key} data-tip={!readOnly && !tickable(p) ? "You don't hold this permission." : undefined}>
                    <Checkbox
                      checked={keys.has(p.key)}
                      disabled={!tickable(p)}
                      onChange={(on) => toggle(p.key, on)}
                      label={
                        <span className="stack">
                          <span className="row">
                            {p.description}
                            {p.highImpact && <Chip tone="warn">High impact</Chip>}
                          </span>
                          <code>{p.key}</code>
                        </span>
                      }
                    />
                  </span>
                ))}
              </div>
            );
          })}
        </div>
      </Field>
    </Modal>
  );
}
