import { Button, SearchField, Segmented } from '@lepide/ds-react';
import { useCallback, useMemo, useState } from 'react';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import { SettingsPage } from '../../../shared/settings-layout/SettingsLayout';
import { ApiKeysTab } from './ApiKeysTab';
import { MembersTab } from './MembersTab';
import { RolesTab } from './RolesTab';

type Tab = 'members' | 'roles' | 'api-keys';

/** Settings › Role management (settings-role-management.md): Members, Roles and API keys. */
export function RoleManagementPage() {
  const session = useCurrentSession();
  const can = (key: string) => session.permissions.includes(key);
  const tabs: { value: Tab; label: string }[] = [
    { value: 'members', label: 'Members' },
    ...(can('core.roles.view') ? [{ value: 'roles' as const, label: 'Roles' }] : []),
    ...(can('core.api_keys.view') ? [{ value: 'api-keys' as const, label: 'API keys' }] : []),
  ];
  const [tab, setTab] = useState<Tab>('members');
  const [searches, setSearches] = useState<Record<Tab, string>>({ members: '', roles: '', 'api-keys': '' });
  const [counts, setCounts] = useState<Partial<Record<Tab, number>>>({});
  const [selected, setSelected] = useState<string[]>([]);
  const [removable, setRemovable] = useState(0);
  const [opened, setOpened] = useState<'add-member' | 'remove' | 'add-role' | 'create-key' | null>(null);
  const close = useCallback(() => setOpened(null), []);
  const [onMembers, onRoles, onKeys] = useMemo(
    () => (['members', 'roles', 'api-keys'] as const).map((t) => (n: number) => setCounts((c) => (c[t] === n ? c : { ...c, [t]: n }))),
    [],
  ) as [(n: number) => void, (n: number) => void, (n: number) => void];
  const search = searches[tab];
  const setSearch = (v: string) => setSearches((s) => ({ ...s, [tab]: v }));
  const searchLabel = { members: 'Search members', roles: 'Search roles', 'api-keys': 'Search API keys' }[tab];

  const actions = (
    <>
      <SearchField value={search} onChange={setSearch} placeholder="Search" ariaLabel={searchLabel} />
      {tab === 'members' && can('core.users.manage') && (
        <>
          <Button variant="danger" icon="trash" disabled={removable === 0} onClick={() => setOpened('remove')}>
            Remove members
          </Button>
          <Button variant="primary" icon="plus" onClick={() => setOpened('add-member')}>
            Add members
          </Button>
        </>
      )}
      {tab === 'roles' && can('core.roles.manage') && (
        <Button variant="primary" icon="plus" onClick={() => setOpened('add-role')}>
          Add role
        </Button>
      )}
      {tab === 'api-keys' && can('core.api_keys.manage') && (
        <Button variant="primary" icon="plus" onClick={() => setOpened('create-key')}>
          Create API key
        </Button>
      )}
    </>
  );

  return (
    <SettingsPage section="role-management" actions={actions}>
      {tabs.length > 1 && (
        <Segmented
          ariaLabel="Role management"
          value={tab}
          onChange={(v) => setTab(v as Tab)}
          items={tabs.map((t) => ({ value: t.value, label: t.label, count: counts[t.value] }))}
        />
      )}
      {tab === 'members' && (
        <MembersTab
          search={searches.members}
          selected={selected}
          onSelected={setSelected}
          addOpen={opened === 'add-member'}
          onAddClose={close}
          removeOpen={opened === 'remove'}
          onRemoveClose={close}
          onCount={onMembers}
          onRemovable={setRemovable}
        />
      )}
      {tab === 'roles' && <RolesTab search={searches.roles} addOpen={opened === 'add-role'} onAddClose={close} onCount={onRoles} />}
      {tab === 'api-keys' && (
        <ApiKeysTab search={searches['api-keys']} createOpen={opened === 'create-key'} onCreate={() => setOpened('create-key')} onCreateClose={close} onCount={onKeys} />
      )}
    </SettingsPage>
  );
}
