import { EmptyState, Icon, ModuleIcon, type ModuleIconName } from '@lepide/ds-react';
import { Link } from 'react-router';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import type { Session } from '../../../shared/session/session';

/** Security module tiles in home.md §2.3's order, each shown when licensed and accessible. */
const TILES: { key: string; name: string; icon: ModuleIconName; text: string; to: string }[] = [
  { key: 'auditor', name: 'Auditor', icon: 'auditor', text: 'Track user interactions to sensitive data and key infrastructure.', to: '/auditor' },
  { key: 'identify', name: 'Identify', icon: 'identify', text: 'Discover and classify sensitive data based on risk and value.', to: '/identify' },
  { key: 'protect', name: 'Protect', icon: 'protect', text: 'Identify and adjust overly permissive file or folder access.', to: '/protect' },
  { key: 'trust', name: 'Trust', icon: 'trust', text: 'Identify permission changes and users with privileged access.', to: '/trust' },
  { key: 'detect', name: 'Detect', icon: 'detect', text: 'Detect and respond to threats with anomaly detection and alerts.', to: '/detect' },
];

/** home.md §2.1: by the browser's local hour; the first word of the display name, or the login before "@". */
export function greeting(hour: number, displayName: string, login: string): string {
  const part = hour >= 5 && hour < 12 ? 'Good morning' : hour >= 12 && hour < 18 ? 'Good afternoon' : 'Good evening';
  const name = displayName.trim().split(/\s+/)[0] || login.split('@')[0] || '';
  return `${part}, ${name}`;
}

export function homeTiles(session: Session) {
  return TILES.filter((t) => session.modules.some((m) => m.key === t.key && m.licensed && m.accessible));
}

/** `/` (home.md): the hero and the module tiles; the Lepide AI card from M10 and the workspace tiles from M3. */
export function HomePage({ now = new Date() }: { now?: Date }) {
  const session = useCurrentSession();
  const tiles = homeTiles(session);

  return (
    <div className="sub sub--home">
      <header className="home-head">
        <h1 className="hero__title">{greeting(now.getHours(), session.user?.displayName ?? '', session.user?.login ?? '')}</h1>
        {tiles.length > 0 && <p className="hero__sub">Open a module below.</p>}
      </header>

      {tiles.length > 0 ? (
        <section className="mods" aria-label="Modules">
          <div className="mods__grid">
            <h3 className="mods__label">
              Security modules<span>{tiles.length}</span>
            </h3>
            {tiles.map((t) => (
              <Link key={t.key} to={t.to} className={`lf-card mod mod--${t.key}`} aria-label={t.name}>
                <div className="mod__top">
                  <span className="mod__ic">
                    <ModuleIcon name={t.icon} size={20} />
                  </span>
                </div>
                <div className="mod__text">
                  <h4>{t.name}</h4>
                  <p>{t.text}</p>
                </div>
                <div className="mod__foot">
                  <span />
                  <span className="mod__arrow">
                    <Icon name="arrow" size={14} />
                  </span>
                </div>
              </Link>
            ))}
          </div>
        </section>
      ) : (
        <EmptyState
          compact
          title="No modules are available"
          message="Your licence or your role does not include a security module."
          // home.md §4: "Open licence management" for holders of core.licence.view once that screen exists (M11); until then no action.
        />
      )}
    </div>
  );
}
