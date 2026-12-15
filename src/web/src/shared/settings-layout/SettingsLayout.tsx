import { ConfirmDialog, EmptyState, PageHeader, SectionNav, type IconName, type SectionNavItem } from '@lepide/ds-react';
import { useEffect, type ReactNode } from 'react';
import { Navigate, useBlocker } from 'react-router';
import { useCurrentSession } from '../../app/shell/sessionContext';
import type { Session } from '../session/session';

type SettingsItem = { value: string; label: string; icon: IconName; to: string; shown: (s: Session) => boolean };

const has = (s: Session, key: string) => s.permissions.includes(key);

/**
 * The Settings section navigation of core.md §8.3, in its order, with the items built so far. An item is shown only when its conditions hold;
 * sections of later milestones have no item until they are built.
 */
export const SETTINGS_ITEMS: SettingsItem[] = [
  { value: 'add-data-source', label: 'Add data source', icon: 'plug', to: '/settings/add-data-source', shown: (s) => has(s, 'core.data_sources.view') },
  { value: 'general', label: 'General settings', icon: 'sliders', to: '/settings/general', shown: (s) => has(s, 'core.settings.view') },
  { value: 'role-management', label: 'Role management', icon: 'users', to: '/settings/role-management', shown: (s) => has(s, 'core.users.view') },
  { value: 'logs', label: 'Logs', icon: 'list', to: '/settings/logs', shown: (s) => has(s, 'core.audit_log.view') },
  {
    value: 'application-url',
    label: 'Application URL',
    icon: 'link',
    to: '/settings/application-url',
    shown: (s) => s.deployment.profile === 'self_hosted' && has(s, 'core.settings.view'),
  },
];

export function visibleSettings(session: Session): SettingsItem[] {
  return SETTINGS_ITEMS.filter((item) => item.shown(session));
}

/** `/settings`: the first section the user can see (core.md §8.3), or the no-access state. */
export function SettingsIndex() {
  const first = visibleSettings(useCurrentSession())[0];
  return first ? <Navigate to={first.to} replace /> : <NoAccess />;
}

export function NoAccess() {
  return <EmptyState icon="lock" title="You don't have access to this page" message="Ask an administrator if you need it." />;
}

/** The frame every settings screen shares: header, section navigation, and the body (or the no-access state). */
export function SettingsPage({
  section,
  actions,
  children,
  trail,
}: {
  section: string;
  actions?: ReactNode;
  children: ReactNode;
  /** A page below the section (Add data source › File server): its title, after the section's crumb. */
  trail?: string;
}) {
  const session = useCurrentSession();
  const items = visibleSettings(session);
  const current = SETTINGS_ITEMS.find((i) => i.value === section)!;
  const allowed = items.some((i) => i.value === section);
  const navItems: SectionNavItem[] = items.map((i) => ({ value: i.value, label: i.label, icon: i.icon, to: i.to }));
  const crumbs = trail
    ? [{ label: 'Home', to: '/' }, { label: 'Settings', to: '/settings' }, { label: current.label, to: current.to }, { label: trail }]
    : [{ label: 'Home', to: '/' }, { label: 'Settings', to: '/settings' }, { label: current.label }];

  return (
    <div className="sub">
      <PageHeader crumbs={crumbs} title={trail ?? current.label} actions={allowed ? actions : undefined} />
      <div className="settings">
        {navItems.length > 0 && <SectionNav title="Categories" ariaLabel="Settings sections" selectLabel="Settings section" value={section} items={navItems} />}
        <section className="settings__body" aria-label={current.label}>
          {allowed ? children : <NoAccess />}
        </section>
      </div>
    </div>
  );
}

/** GR-5: leaving a page with unsaved changes asks first (inside the app and when the browser tab closes). */
export function LeaveGuard({ dirty }: { dirty: boolean }) {
  const blocker = useBlocker(({ currentLocation, nextLocation }) => dirty && currentLocation.pathname !== nextLocation.pathname);

  useEffect(() => {
    if (!dirty) {
      return undefined;
    }

    const handler = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener('beforeunload', handler);
    return () => window.removeEventListener('beforeunload', handler);
  }, [dirty]);

  return (
    <ConfirmDialog
      open={blocker.state === 'blocked'}
      onClose={() => blocker.reset?.()}
      onConfirm={() => blocker.proceed?.()}
      title="Leave without saving?"
      message="Your changes on this page will be lost."
      confirmLabel="Leave page"
    />
  );
}
