import { render, screen } from '@testing-library/react';
import { App } from '../../../app/App';
import type { Session } from '../../../shared/session/session';
import { greeting, homeTiles } from './HomePage';

function session(modules: Session['modules'] = [], permissions: string[] = ['core.home.view']): Session {
  return {
    user: { id: '00000000-0000-4000-8000-000000000001', displayName: 'Ann Lee', login: 'ann.lee@corp.example.com', email: null, kind: 'local', builtIn: false, recoveryCodesLeft: 10 },
    tenant: { id: '00000000-0000-4000-8000-000000000002', name: 'Example Ltd' },
    roles: [{ id: '00000000-0000-4000-8000-000000000003', name: 'Platform admin', scope: null }],
    permissions,
    modules,
    features: [],
    licence: { status: 'active', validTo: null, graceEndsOn: null, daysRemaining: null, readOnly: false, overMetrics: [] },
    deployment: { profile: 'self_hosted', primaryTenant: true, multiTenant: false },
    settings: { organisationName: 'Example Ltd', timeZone: 'Europe/London', dashboardRefreshMinutes: 15, aiEnabled: false, idleTimeoutMinutes: 30 },
    session: { expiresAt: null, secondFactorVerifiedAt: null },
    csrfToken: 'token',
    productVersion: '1.0.0',
  };
}

const mod = (key: string, licensed: boolean, accessible: boolean) => ({ key, name: key, licensed, accessible });

describe('Home (home.md)', () => {
  it('TC-HOME-01 greets by the local hour', () => {
    expect([9, 12, 17, 18, 3].map((h) => greeting(h, 'Ann Lee', ''))).toEqual([
      'Good morning, Ann',
      'Good afternoon, Ann',
      'Good afternoon, Ann',
      'Good evening, Ann',
      'Good evening, Ann',
    ]);
  });

  it('TC-HOME-02 uses the login when the display name is empty', () => {
    expect(greeting(9, '', 'ann.lee@corp.example.com')).toBe('Good morning, ann.lee');
  });

  it('TC-HOME-03 shows only modules that are licensed and accessible, in order', () => {
    const tiles = homeTiles(session([mod('trust', true, true), mod('detect', true, false), mod('auditor', true, true), mod('identify', false, true)]));
    expect(tiles.map((t) => t.name)).toEqual(['Auditor', 'Trust']);
  });

  it('TC-HOME-04 and TC-HOME-12 show the hero without a subtitle and the empty state when no module qualifies', async () => {
    vi.stubGlobal('fetch', async () => new Response(JSON.stringify(session()), { status: 200, headers: { 'Content-Type': 'application/json' } }));
    render(<App initialPath="/" />);

    expect(await screen.findByRole('heading', { name: /^Good (morning|afternoon|evening), Ann$/ })).toBeInTheDocument();
    expect(screen.getByText('No modules are available')).toBeInTheDocument();
    expect(screen.queryByText('Open a module below.')).not.toBeInTheDocument();
    expect(screen.queryByText(/AI Shield/)).not.toBeInTheDocument();
    expect(screen.queryByText('New')).not.toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  it('TC-HOME-11 shows the shell error state when the session cannot load', async () => {
    vi.stubGlobal('fetch', async () => new Response(null, { status: 500 }));
    render(<App initialPath="/" />);

    expect(await screen.findByText("The console couldn't load")).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
    vi.unstubAllGlobals();
  });
});
