import { Button, Card, EmptyState, PageLoader, SearchField, TilePicker } from '@lepide/ds-react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { useNavigate } from 'react-router';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import { SettingsPage } from '../../../shared/settings-layout/SettingsLayout';
import { get, type KindSummary } from './dataSourcesApi';
import { KIND_ROUTES, dataSourceTiles, matchesTile } from './fileServerRules';

/** `/settings/add-data-source` (settings-add-data-source.md): the on-premises data source tiles. The cloud cards come with M9. */
export function AddDataSourcePage() {
  const session = useCurrentSession();
  const navigate = useNavigate();
  const [search, setSearch] = useState('');
  const summary = useQuery({ queryKey: ['data-sources', 'summary'], queryFn: () => get<{ kinds: KindSummary[] }>('/api/v1/data-sources/summary'), retry: false });
  const searchField = <SearchField value={search} onChange={setSearch} ariaLabel="Search data sources" placeholder="Search data sources" />;

  let body;
  if (summary.isError) {
    body = (
      <EmptyState tone="error" title="Data sources could not be loaded" message="Check your connection, then try again." action={<Button onClick={() => void summary.refetch()}>Try again</Button>} />
    );
  } else if (!summary.data) {
    body = <PageLoader />;
  } else {
    const tiles = dataSourceTiles(summary.data.kinds);
    const shown = tiles.filter((t) => matchesTile(t, search));
    if (tiles.length === 0) {
      body = (
        <EmptyState
          title="No data sources are available"
          message="Your licence does not include a data source."
          action={session.permissions.includes('core.licence.view') ? <Button onClick={() => navigate('/settings/license-management')}>Open licence management</Button> : undefined}
        />
      );
    } else if (shown.length === 0) {
      body = <p className="lf-muted">No data sources match "{search.trim()}".</p>;
    } else {
      body = (
        <Card title="Data source">
          <TilePicker
            ariaLabel="Data source"
            options={shown.map((t) => ({ ...t, icon: t.value === 'windows_file_server' ? 'server' : 'users' }))}
            value=""
            onChange={(kind) => {
              const to = KIND_ROUTES[kind];
              if (to) navigate(to);
            }}
          />
        </Card>
      );
    }
  }

  return (
    <SettingsPage section="add-data-source" actions={searchField}>
      {body}
    </SettingsPage>
  );
}
