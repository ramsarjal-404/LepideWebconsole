import { Avatar, Banner, Button, Chip, Dropdown, EmptyState, Icon, MARK_URL, Menu, ModuleIcon, PageLoader, fmtDate, useTheme, type ModuleIconName } from '@lepide/ds-react';
import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { Link, Outlet, useLocation, useNavigate } from 'react-router';
import { api, onUnauthorized, setCsrfToken } from '../../shared/api/client';
import { signInAddress } from '../../shared/session/landing';
import { fetchSession, markSignedOutByUser, sessionKey, takeSignedOutByUser, useSession, type Session } from '../../shared/session/session';

/** A visitor who never signed in keeps the page to return to; after a deliberate sign-out the plain sign-in page. */
function takeOrPlain(here: string, wasSignedIn: boolean): string {
  return wasSignedIn ? '/login' : signInAddress(here);
}
import { visibleSettings } from '../../shared/settings-layout/SettingsLayout';
import { toTenantDate } from '../../shared/time/tenantTime';
import { ChangePasswordDialog, RecoveryCodesDialog } from './AccountDialogs';
import { SessionContext } from './sessionContext';

/** Security modules in the sidebar's order (core.md §9.9), each shown when licensed and accessible. */
const MODULES: { key: string; name: string; icon: ModuleIconName; to: string }[] = [
  { key: 'auditor', name: 'Auditor', icon: 'auditor', to: '/auditor' },
  { key: 'trust', name: 'Trust', icon: 'trust', to: '/trust' },
  { key: 'detect', name: 'Detect', icon: 'detect', to: '/detect' },
  { key: 'protect', name: 'Protect', icon: 'protect', to: '/protect' },
  { key: 'identify', name: 'Identify', icon: 'identify', to: '/identify' },
];

export function visibleModules(session: Session) {
  return MODULES.filter((m) => session.modules.some((s) => s.key === m.key && s.licensed && s.accessible));
}

function NavItem({ to, label, icon, current }: { to: string; label: string; icon: React.ReactNode; current: boolean }) {
  return (
    <Link to={to} className="lf-dock__item" aria-current={current ? 'page' : undefined}>
      <span data-nav-icon>{icon}</span>
      <span className="lf-dock__label">{label}</span>
    </Link>
  );
}

function AccountMenu({ session }: { session: Session }) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { theme, setTheme } = useTheme();
  const name = session.user?.displayName ?? '';
  const [dialog, setDialog] = useState<'password' | 'codes' | null>(null);

  async function signOut() {
    await api.POST('/api/v1/auth/sign-out');
    markSignedOutByUser();
    setCsrfToken(null);
    queryClient.setQueryData(sessionKey, { kind: 'signed_out' });
    navigate('/login', { replace: true });
  }

  return (
    <>
      <Menu
        align="up"
        label="Account"
        width={280}
        trigger={(p) => (
          // No aria-label: the name is the visible text, so it always matches it (WCAG 2.5.3 label in name).
          <button type="button" className="lf-dock__item lf-dock__account" {...p}>
            <span className="lf-dock__avatar" aria-hidden="true">
              <Avatar name={name} size={26} />
            </span>
            <span className="lf-dock__label">{name}</span>
          </button>
        )}
      >
        {(close) => (
          <div className="stack">
            <div>
              <strong>{name}</strong>
              <p className="lf-muted">{session.user?.login}</p>
              {session.roles[0] && <Chip tone="brand">{session.roles[0].name}</Chip>}
            </div>
            <Dropdown
              ariaLabel="Theme"
              size="sm"
              value={theme}
              onChange={(t) => setTheme(t as typeof theme)}
              options={[
                { value: 'light', label: 'Light' },
                { value: 'dark', label: 'Dark' },
                { value: 'hc', label: 'High contrast' },
              ]}
            />
            {session.user?.kind === 'local' && (
              <Button
                icon="lock"
                onClick={() => {
                  close();
                  setDialog('password');
                }}
              >
                Change password
              </Button>
            )}
            <Button
              icon="key"
              onClick={() => {
                close();
                setDialog('codes');
              }}
            >
              Recovery codes
            </Button>
            <Button
              icon="logout"
              onClick={() => {
                close();
                void signOut();
              }}
            >
              Sign out
            </Button>
          </div>
        )}
      </Menu>
      {dialog === 'password' && <ChangePasswordDialog onClose={() => setDialog(null)} />}
      {dialog === 'codes' && <RecoveryCodesDialog login={session.user?.login ?? ''} onClose={() => setDialog(null)} />}
    </>
  );
}

/** The licence banners of core.md §9.5, above the page content: expiring and over-limit for holders of core.licence.view; grace and expired for everyone. */
export function LicenceBanners({ session }: { session: Session }) {
  const licence = session.licence;
  const zone = session.settings.timeZone;
  const day = (instant: string | null) => (instant ? fmtDate(toTenantDate(instant, zone)) : '');
  const canView = session.permissions.includes('core.licence.view');
  const banners: { tone: 'warning' | 'error'; text: string }[] = [];
  if (licence.readOnly || licence.status === 'expired') {
    banners.push({ tone: 'error', text: 'Your licence has expired. The console is read-only until a licence is activated.' });
  } else if (licence.status === 'grace') {
    banners.push({ tone: 'error', text: `Your licence expired on ${day(licence.validTo)}. The console becomes read-only on ${day(licence.graceEndsOn)}.` });
  } else if (licence.status === 'expiring' && canView) {
    banners.push({ tone: 'warning', text: `Your licence expires on ${day(licence.validTo)}.` });
  }

  if (licence.overMetrics.length > 0 && canView) {
    banners.push({ tone: 'warning', text: `You are using more than your licence covers: ${licence.overMetrics.join(', ')}.` });
  }

  return (
    <>
      {banners.map((b) => (
        <Banner key={b.text} tone={b.tone}>
          {b.text}
        </Banner>
      ))}
    </>
  );
}

/**
 * The console shell of core.md §9.9 and design specification §4.1: the floating sidebar and the top bar around every signed-in page.
 * It loads the session, refreshes it every 5 minutes as a background request, and sends the user to sign in when it ends.
 */
export function ConsoleShell() {
  const session = useSession();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  const wasSignedIn = useRef(false);
  const here = location.pathname + location.search;

  useEffect(() => {
    if (session.data?.kind === 'signed_in') {
      wasSignedIn.current = true;
      return;
    }

    if (session.data) {
      // A deliberate sign-out goes to the plain sign-in page; anything else that ends a session says so.
      const ended = wasSignedIn.current && !takeSignedOutByUser();
      navigate(ended ? signInAddress(here, 'expired') : takeOrPlain(here, wasSignedIn.current), { replace: true });
    }
  }, [session.data, navigate, here]);

  useEffect(() => onUnauthorized(() => void queryClient.invalidateQueries({ queryKey: sessionKey })), [queryClient]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      void fetchSession(true)
        .then((state) => queryClient.setQueryData(sessionKey, state))
        .catch(() => undefined);
    }, 5 * 60_000);
    return () => window.clearInterval(timer);
  }, [queryClient]);

  if (session.isError) {
    return (
      <main className="main">
        <EmptyState
          tone="error"
          title="The console couldn't load"
          message="Check your connection, then try again."
          action={<Button onClick={() => void session.refetch()}>Try again</Button>}
        />
      </main>
    );
  }

  if (session.data?.kind !== 'signed_in') {
    return <PageLoader />;
  }

  const current = session.data.session;
  return (
    <SessionContext.Provider value={current}>
      <section className="view console">
        <div className="console__dock">
          <nav className="lf-dock" aria-label="Modules">
            {/* The design specification's sample adds aria-label="Lepide home", which does not contain the visible text (WCAG 2.5.3);
                without it the link is named by what it shows. */}
            <Link to="/" className="lf-dock__brand">
              <span className="lf-dock__mark">
                <img src={MARK_URL} alt="" />
              </span>
              <span>
                <b>Lepide</b>
                <small>Data Security Platform</small>
              </span>
            </Link>
            <div className="lf-dock__items">
              <NavItem to="/" label="Home" icon={<Icon name="home" size={19} />} current={location.pathname === '/'} />
              {visibleModules(current).length > 0 && <p className="nav-label">Modules</p>}
              {visibleModules(current).map((m) => (
                <NavItem key={m.key} to={m.to} label={m.name} icon={<ModuleIcon name={m.icon} size={19} />} current={location.pathname.startsWith(m.to)} />
              ))}
            </div>
            <div className="lf-dock__foot">
              {/* Settings when at least one of its sections is visible (core.md §8.3, §9.9). */}
              {visibleSettings(current).length > 0 && (
                <NavItem to="/settings" label="Settings" icon={<Icon name="settings" size={19} />} current={location.pathname.startsWith('/settings')} />
              )}
              <AccountMenu session={current} />
            </div>
          </nav>
        </div>
        <div className="shell">
          <header className="topbar">
            <div className="topbar__right" />
          </header>
          <main className="main">
            <LicenceBanners session={current} />
            <Outlet />
          </main>
        </div>
      </section>
    </SessionContext.Provider>
  );
}
