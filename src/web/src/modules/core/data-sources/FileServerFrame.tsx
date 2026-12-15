import { Button, Segmented } from '@lepide/ds-react';
import type { ReactNode } from 'react';
import { useNavigate } from 'react-router';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import { SettingsPage } from '../../../shared/settings-layout/SettingsLayout';

export const FILE_SERVER_TABS = [
  { value: 'servers', label: 'File servers', to: '/settings/add-data-source/file-server' },
  { value: 'rules', label: 'Audit rules and policies', to: '/settings/add-data-source/file-server/rules' },
  { value: 'users', label: 'User groups', to: '/settings/add-data-source/file-server/users' },
  { value: 'general', label: 'General settings', to: '/settings/add-data-source/file-server/general' },
] as const;

export type FileServerTab = (typeof FILE_SERVER_TABS)[number]['value'];

export const usePermission = () => {
  const session = useCurrentSession();
  return (key: string) => session.permissions.includes(key);
};

/**
 * The page every file server tab shares (settings-add-data-source-file-server.md §2.1): crumbs Home › Settings › Add data source ›
 * File server, the ghost "All data sources" followed by the tab's own header actions, then the four tabs, each a route.
 */
export function FileServerFrame({ tab, actions, children }: { tab: FileServerTab; actions?: ReactNode; children: ReactNode }) {
  const navigate = useNavigate();
  return (
    <SettingsPage
      section="add-data-source"
      trail="File server"
      actions={
        <>
          <Button variant="ghost" onClick={() => navigate('/settings/add-data-source')}>
            All data sources
          </Button>
          {actions}
        </>
      }
    >
      <Segmented
        mode="tabs"
        ariaLabel="File server settings"
        items={FILE_SERVER_TABS.map((t) => ({ value: t.value, label: t.label }))}
        value={tab}
        onChange={(value) => navigate(FILE_SERVER_TABS.find((t) => t.value === value)!.to)}
      />
      <div className="stack" style={{ marginTop: 'var(--s-4, 16px)', display: 'grid', gap: 'var(--s-4, 16px)' }}>
        {children}
      </div>
    </SettingsPage>
  );
}

/** `h3.section-title` and its `.lf-muted` line. */
export function SectionIntro({ title, text }: { title: string; text: string }) {
  return (
    <div>
      <h3 className="section-title">{title}</h3>
      <p className="lf-muted">{text}</p>
    </div>
  );
}
