import {
  Button,
  ConfirmDialog,
  DataTable,
  EmptyState,
  Field,
  IconButton,
  Modal,
  Pager,
  SearchField,
  SelectField,
  TextField,
  focusFirstError,
  useToast,
} from '@lepide/ds-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { ProblemError, del, get, list, post, put, type DataSourceItem, type Identity, type Member, type UserGroup } from './dataSourcesApi';
import { FileServerFrame, SectionIntro, usePermission } from './FileServerFrame';
import { GROUPS_PER_PAGE, USER_TYPES, USERS_PER_GROUP, addOnce, groupRows, userGroupErrors, type GroupRow } from './fileServerRules';

const GROUPS = ['file-audit-user-groups'];

/** `/settings/add-data-source/file-server/users` (settings-add-data-source-file-server-users.md). */
export function UsersTab() {
  const can = usePermission();
  const manage = can('core.file_auditing.manage');
  const toast = useToast();
  const queryClient = useQueryClient();
  const groups = useQuery({ queryKey: GROUPS, queryFn: () => list<UserGroup>('/api/v1/file-audit-user-groups'), retry: false });
  const [search, setSearch] = useState('');
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [page, setPage] = useState(1);
  const [dialog, setDialog] = useState<null | { group: UserGroup | null }>(null);
  const [removing, setRemoving] = useState<{ group: UserGroup; member: Member } | null>(null);
  const [deleting, setDeleting] = useState<UserGroup | null>(null);
  const [nudge, setNudge] = useState<string | null>(null);
  const reload = () => void queryClient.invalidateQueries({ queryKey: GROUPS });

  useEffect(() => setPage(1), [search]);

  const all = groups.data ?? [];
  const { rows, groupCount } = groupRows(all, search, collapsed, page);
  const toggle = (id: string) =>
    setCollapsed((c) => {
      const next = new Set(c);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  async function removeMember() {
    if (!removing) return;
    const { group, member } = removing;
    if (group.members.length <= 1) {
      setNudge('A group needs at least one user. Delete the group instead.');
      return;
    }

    try {
      await put(`/api/v1/file-audit-user-groups/${group.id}`, {
        name: group.name,
        description: group.description,
        memberIdentityIds: group.members.filter((m) => m.identityId !== member.identityId).map((m) => m.identityId),
        version: group.version,
      });
      toast({ variant: 'success', message: `${member.account} removed from ${group.name}` });
      setRemoving(null);
    } catch (e) {
      toast({ variant: 'error', message: e instanceof ProblemError ? e.message : 'The user could not be removed. Try again.' });
    }

    reload();
  }

  async function deleteGroup() {
    if (!deleting) return;
    try {
      await del(`/api/v1/file-audit-user-groups/${deleting.id}`);
      toast({ variant: 'success', message: `${deleting.name} deleted` });
      setDeleting(null);
      reload();
    } catch (e) {
      if (e instanceof ProblemError && e.problem.code === 'conflict.group_in_use') {
        setNudge(`${deleting.name} is used by ${deleting.usedByRules.map((r) => r.name).join(', ')}. Remove it from those rules first.`);
      } else {
        toast({ variant: 'error', message: 'The group could not be deleted. Try again.' });
      }
    }
  }

  let body;
  if (groups.isError) {
    body = <EmptyState tone="error" title="User groups could not be loaded" action={<Button onClick={() => void groups.refetch()}>Try again</Button>} />;
  } else if (groups.data && all.length === 0) {
    body = (
      <EmptyState
        title="No user groups yet"
        message="Add a group of users to use it in an audit rule."
        action={manage ? <Button onClick={() => setDialog({ group: null })}>Add user group</Button> : undefined}
      />
    );
  } else {
    body = (
      <>
        <DataTable<GroupRow>
          pager={false}
          rows={rows}
          rowKey={(r) => r.key}
          loading={groups.isLoading}
          noun={['row', 'rows']}
          toolbar={<SearchField value={search} onChange={setSearch} ariaLabel="Search user groups" placeholder="Search user groups" />}
          noResults={`No user groups match "${search.trim()}".`}
          filtered={!!search.trim()}
          columns={[
            {
              key: 'name',
              header: 'User name',
              render: (r) =>
                r.type === 'group' ? (
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <IconButton icon="chevron" label={`${r.expanded ? 'Collapse' : 'Expand'} ${r.group.name}`} onClick={() => toggle(r.group.id)} />
                    <strong>{r.group.name}</strong>
                    <span className="lf-muted">
                      (Users: {r.group.members.length}, Rules: {r.group.usedByRules.length})
                    </span>
                  </span>
                ) : r.type === 'user' ? (
                  <span style={{ paddingLeft: 32 }}>{r.member.account}</span>
                ) : (
                  <span className="lf-muted" style={{ paddingLeft: 32 }}>
                    and {r.more} more. Edit the group to see them all.
                  </span>
                ),
            },
            { key: 'origin', header: 'Domain or file server', render: (r) => (r.type === 'user' ? r.member.origin : null) },
            { key: 'type', header: 'User type', render: (r) => (r.type === 'user' ? USER_TYPES[r.member.userType] : null) },
            {
              key: 'description',
              header: 'Description',
              render: (r) => (r.type === 'group' ? r.group.description : r.type === 'user' ? (r.member.displayName ?? '') : null),
            },
          ]}
          rowActions={
            manage
              ? (r) =>
                  r.type === 'group' ? (
                    <>
                      <IconButton icon="edit" label={`Edit ${r.group.name}`} onClick={() => setDialog({ group: r.group })} />
                      <IconButton icon="trash" label={`Delete ${r.group.name}`} onClick={() => setDeleting(r.group)} />
                    </>
                  ) : r.type === 'user' ? (
                    <IconButton icon="x" label={`Remove ${r.member.account} from ${r.group.name}`} onClick={() => setRemoving({ group: r.group, member: r.member })} />
                  ) : null
              : undefined
          }
        />
        {groupCount > GROUPS_PER_PAGE && (
          <Pager total={groupCount} noun={['group', 'groups']} page={page} pages={Math.ceil(groupCount / GROUPS_PER_PAGE)} size={GROUPS_PER_PAGE} sizes={[GROUPS_PER_PAGE]} onPage={setPage} onSize={() => {}} />
        )}
      </>
    );
  }

  return (
    <FileServerFrame
      tab="users"
      actions={
        manage && (
          <Button variant="primary" icon="plus" onClick={() => setDialog({ group: null })}>
            Add user group
          </Button>
        )
      }
    >
      <SectionIntro title="User groups" text="The sets of users that audit rules refer to. Add, modify and remove groups and their users here." />
      {body}
      {dialog && (
        <UserGroupDialog
          group={dialog.group}
          names={all.filter((g) => g.id !== dialog.group?.id).map((g) => g.name)}
          onClose={() => setDialog(null)}
          onSaved={reload}
        />
      )}
      {removing && (
        <ConfirmDialog
          open
          title={`Remove ${removing.member.account} from ${removing.group.name}?`}
          message={`Rules that use ${removing.group.name} stop applying to this user within a minute.`}
          confirmLabel="Remove"
          onClose={() => {
            setRemoving(null);
            setNudge(null);
          }}
          onConfirm={() => void removeMember()}
        >
          {nudge && <p className="fld__error">{nudge}</p>}
        </ConfirmDialog>
      )}
      {deleting && (
        <ConfirmDialog
          open
          destructive
          title={`Delete ${deleting.name}?`}
          message="The group is deleted. The users themselves are not affected."
          confirmLabel="Delete group"
          onClose={() => {
            setDeleting(null);
            setNudge(null);
          }}
          onConfirm={() => void deleteGroup()}
        >
          {nudge && <p className="fld__error">{nudge}</p>}
        </ConfirmDialog>
      )}
    </FileServerFrame>
  );
}

const memberOf = (i: Identity, sources: DataSourceItem[]): Member => {
  const source = sources.find((s) => s.id === i.dataSourceId);
  const isFile = source?.kind === 'windows_file_server';
  const origin = isFile ? (source?.fileServer?.host ?? '') : (source?.activeDirectory?.dnsName ?? source?.name ?? '');
  const short = (isFile ? origin.split('.')[0] : origin.split('.')[0])?.toUpperCase() ?? '';
  return {
    identityId: i.id,
    name: i.name,
    displayName: i.displayName,
    account: `${short}\\${i.name}`,
    origin,
    userType: isFile ? (i.kind === 'group' ? 'local_group' : 'local_user') : i.kind === 'group' ? 'domain_group' : 'domain_user',
    deleted: i.deleted,
  };
};

function UserGroupDialog({ group, names, onClose, onSaved }: { group: UserGroup | null; names: string[]; onClose: () => void; onSaved: () => void }) {
  const toast = useToast();
  const [name, setName] = useState(group?.name ?? '');
  const [description, setDescription] = useState(group?.description ?? '');
  const [members, setMembers] = useState<Member[]>(group?.members ?? []);
  const [errors, setErrors] = useState<{ name?: string; description?: string; members?: string }>({});
  const [busy, setBusy] = useState(false);
  const [picker, setPicker] = useState<null | 'domain' | 'file'>(null);
  const [menu, setMenu] = useState(false);

  async function submit() {
    const found = userGroupErrors({ name, description, members }, names);
    setErrors(found);
    if (Object.keys(found).length) return focusFirstError();
    setBusy(true);
    const body = { name: name.trim(), description: description || null, memberIdentityIds: members.map((m) => m.identityId), version: group?.version };
    try {
      if (group) {
        await put(`/api/v1/file-audit-user-groups/${group.id}`, body);
        toast({ variant: 'success', title: 'Changes saved', message: 'Rules that use the group apply the change within a minute.' });
      } else {
        await post('/api/v1/file-audit-user-groups', body);
        toast({ variant: 'success', title: 'User group added', message: 'Use it in a rule on the Audit rules and policies tab.' });
      }

      onSaved();
      onClose();
    } catch (e) {
      if (e instanceof ProblemError && e.problem.code === 'conflict.duplicate') setErrors({ name: 'A user group with this name already exists.' });
      else toast({ variant: 'error', title: 'Not saved', message: e instanceof ProblemError ? e.message : 'Something went wrong. Try again.' });
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Modal
        open
        onClose={onClose}
        icon="users"
        title={group ? 'Edit user group' : 'Add user group'}
        subtitle="Enter a group name and add users to the group"
        onSubmit={() => void submit()}
        footer={
          <>
            <Button onClick={onClose}>Cancel</Button>
            <Button variant="primary" type="submit" loading={busy}>
              {group ? 'Save changes' : 'Add group'}
            </Button>
          </>
        }
      >
        <div className="fld-row">
          <TextField label="Group name" value={name} maxLength={100} error={errors.name} onChange={setName} />
          <TextField label="Description" value={description} error={errors.description} onChange={setDescription} />
        </div>
        <Field label="Users" error={errors.members}>
          <div className="row row--between" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span>Select users to add to the group</span>
            <span style={{ position: 'relative' }}>
              <Button icon="plus" iconEnd="chevron" aria-haspopup="menu" aria-expanded={menu} onClick={() => setMenu((m) => !m)}>
                Add
              </Button>
              {menu && (
                <div role="menu" className="pop" style={{ position: 'absolute', right: 0, zIndex: 10 }}>
                  <button type="button" role="menuitem" className="pop__item" onClick={() => (setMenu(false), setPicker('domain'))}>
                    Domain users and groups
                  </button>
                  <button type="button" role="menuitem" className="pop__item" onClick={() => (setMenu(false), setPicker('file'))}>
                    File server users
                  </button>
                </div>
              )}
            </span>
          </div>
          <DataTable<Member>
            pager={false}
            rows={members}
            rowKey={(m) => m.identityId}
            noun={['user', 'users']}
            empty={<p className="lf-muted">No users yet.</p>}
            columns={[
              { key: 'name', header: 'User name', value: (m) => m.account },
              { key: 'origin', header: 'Domain or file server', value: (m) => m.origin },
              { key: 'type', header: 'User type', value: (m) => USER_TYPES[m.userType] },
            ]}
            rowActions={(m) => <IconButton icon="x" label={`Remove ${m.account}`} onClick={() => setMembers((list) => list.filter((x) => x.identityId !== m.identityId))} />}
          />
        </Field>
      </Modal>
      {picker && <IdentityPicker kind={picker} onClose={() => setPicker(null)} onPick={(picked) => setMembers((list) => addOnce(list, picked))} />}
    </>
  );
}

function IdentityPicker({ kind, onClose, onPick }: { kind: 'domain' | 'file'; onClose: () => void; onPick: (members: Member[]) => void }) {
  const sources = useQuery({
    queryKey: ['data-sources', 'picker', kind],
    queryFn: () => list<DataSourceItem>('/api/v1/data-sources', { 'filter[kind]': kind === 'domain' ? 'active_directory' : 'windows_file_server' }),
  });
  const sorted = [...(sources.data ?? [])].sort((a, b) => a.name.localeCompare(b.name));
  const [sourceId, setSourceId] = useState('');
  const [text, setText] = useState('');
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState<string[]>([]);
  useEffect(() => {
    if (!sourceId && sorted[0]) setSourceId(sorted[0].id);
  }, [sourceId, sorted]);
  useEffect(() => {
    const timer = setTimeout(() => setQ(text.trim()), 300);
    return () => clearTimeout(timer);
  }, [text]);
  const results = useQuery({
    queryKey: ['identities', sourceId, kind, q],
    enabled: !!sourceId && !!q,
    queryFn: () =>
      get<{ items: Identity[]; total: number }>('/api/v1/identities', {
        'filter[dataSourceId]': sourceId,
        'filter[kind][in]': kind === 'domain' ? 'user,service_account,group' : 'user',
        q,
        page: 1,
        pageSize: 50,
      }),
  });
  const items = results.data?.items ?? [];

  return (
    <Modal
      open
      size="sm"
      onClose={onClose}
      title={kind === 'domain' ? 'Add domain users and groups' : 'Add file server users'}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            disabled={selected.length === 0}
            onClick={() => {
              onPick(items.filter((i) => selected.includes(i.id)).map((i) => memberOf(i, sorted)));
              onClose();
            }}
          >
            Add selected
          </Button>
        </>
      }
    >
      <SelectField label={kind === 'domain' ? 'Domain' : 'File server'} value={sourceId} options={sorted.map((s) => ({ value: s.id, label: s.name }))} onChange={setSourceId} />
      <SearchField value={text} onChange={setText} ariaLabel="Search users" placeholder="Search users" />
      <DataTable<Identity>
        pager={false}
        selectable="multi"
        selected={selected}
        onSelectedChange={setSelected}
        rows={items}
        rowKey={(i) => i.id}
        noun={['user', 'users']}
        loading={results.isFetching}
        empty={<p className="lf-muted">{q ? `No users match "${q}".` : 'Type a name to search.'}</p>}
        columns={[
          { key: 'name', header: 'Name', value: (i) => i.name },
          { key: 'display', header: 'Display name', value: (i) => i.displayName ?? '' },
          { key: 'type', header: 'Type', value: (i) => (i.kind === 'group' ? 'Group' : i.kind === 'service_account' ? 'Service account' : 'User') },
        ]}
      />
      {results.data && results.data.total > USERS_PER_GROUP && <p className="lf-muted">Showing the first 50. Type to narrow the search.</p>}
    </Modal>
  );
}
