import { render, screen } from '@testing-library/react';
import type { Session } from '../../shared/session/session';
import { changePasswordErrors } from './AccountDialogs';
import { LicenceBanners } from './ConsoleShell';

function session(permissions: string[], licence: Partial<Session['licence']>): Session {
  return {
    user: { id: '00000000-0000-4000-8000-000000000001', displayName: 'Ann Lee', login: 'ann.lee@corp.example.com', email: null, kind: 'local', builtIn: false, recoveryCodesLeft: 10 },
    tenant: { id: '00000000-0000-4000-8000-000000000002', name: 'Example Ltd' },
    roles: [],
    permissions: ['core.home.view', ...permissions],
    modules: [],
    features: [],
    licence: { status: 'active', validTo: null, graceEndsOn: null, daysRemaining: null, readOnly: false, overMetrics: [], ...licence },
    deployment: { profile: 'self_hosted', primaryTenant: true, multiTenant: false },
    settings: { organisationName: 'Example Ltd', timeZone: 'Europe/London', dashboardRefreshMinutes: 15, aiEnabled: false, idleTimeoutMinutes: 30 },
    session: { expiresAt: null, secondFactorVerifiedAt: null },
    csrfToken: 'token',
    productVersion: '1.0.0',
  };
}

describe('Account menu › Change password (core.md §9.9)', () => {
  it('asks for each field and for matching passwords before anything is sent', () => {
    expect(changePasswordErrors('', '', '')).toEqual({ currentPassword: 'Enter your current password.', newPassword: 'Enter a new password.' });
    expect(changePasswordErrors('old', 'new-password-1', 'new-password-2')).toEqual({ confirm: 'The passwords do not match.' });
    expect(changePasswordErrors('old', 'new-password-1', 'new-password-1')).toEqual({});
  });
});

describe('Licence banners (core.md §9.5)', () => {
  it('shows nothing for an active licence', () => {
    const { container } = render(<LicenceBanners session={session(['core.licence.view'], {})} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('warns licence viewers that the licence is expiring, and nobody else', () => {
    const expiring = { status: 'expiring', validTo: '2026-12-14T12:00:00Z', daysRemaining: 11 };
    render(<LicenceBanners session={session(['core.licence.view'], expiring)} />);
    expect(screen.getByText('Your licence expires on 14 Dec 2026.')).toBeInTheDocument();

    const { container } = render(<LicenceBanners session={session([], expiring)} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('tells every user in grace when the console becomes read-only', () => {
    render(<LicenceBanners session={session([], { status: 'grace', validTo: '2026-12-14T12:00:00Z', graceEndsOn: '2027-01-13T12:00:00Z' })} />);
    expect(screen.getByText('Your licence expired on 14 Dec 2026. The console becomes read-only on 13 Jan 2027.')).toBeInTheDocument();
  });

  it('says the console is read-only once the licence has expired', () => {
    render(<LicenceBanners session={session([], { status: 'expired', readOnly: true })} />);
    expect(screen.getByText('Your licence has expired. The console is read-only until a licence is activated.')).toBeInTheDocument();
  });

  it('warns licence viewers about use over the licence', () => {
    render(<LicenceBanners session={session(['core.licence.view'], { overMetrics: ['enabled users 5,214 of 5,000'] })} />);
    expect(screen.getByText('You are using more than your licence covers: enabled users 5,214 of 5,000.')).toBeInTheDocument();
  });
});
