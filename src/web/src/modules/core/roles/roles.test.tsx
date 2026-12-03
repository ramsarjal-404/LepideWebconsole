import { render, screen, within } from '@testing-library/react';
import { App } from '../../../app/App';
import type { Session } from '../../../shared/session/session';
import { actionState, addUserErrors, givableRoles, removable, type Member, type Role } from './roleRules';

const ADMIN_ID = '00000000-0000-4000-8000-0000000000a1';
const ME_ID = '00000000-0000-4000-8000-000000000001';

function session(permissions: string[]): Session {
  return {
    user: { id: ME_ID, displayName: 'Ann Lee', login: 'ann.lee@corp.example.com', email: null, kind: 'local', builtIn: false, recoveryCodesLeft: 10 },
    tenant: { id: '00000000-0000-4000-8000-000000000002', name: 'Example Ltd' },
    roles: [],
    permissions: ['core.home.view', ...permissions],
    modules: [],
    features: [],
    licence: { status: 'active', validTo: null, graceEndsOn: null, daysRemaining: null, readOnly: false, overMetrics: [] },
    deployment: { profile: 'self_hosted', primaryTenant: true, multiTenant: false },
    settings: { organisationName: 'Example Ltd', timeZone: 'Europe/London', dashboardRefreshMinutes: 15, aiEnabled: false, idleTimeoutMinutes: 30 },
    session: { expiresAt: null, secondFactorVerifiedAt: null },
    csrfToken: 'token',
    productVersion: '1.0.0',
  };
}

const ADMIN_PERMISSIONS = ['core.users.view', 'core.users.manage', 'core.roles.view', 'core.roles.manage', 'core.security.manage', 'core.settings.view'];

function role(name: string, permissionKeys: string[], builtIn = true): Role {
  return { id: `role-${name}`, name, description: '', builtIn, memberCount: 1, permissionKeys: ['core.home.view', ...permissionKeys], version: 1 };
}

const PLATFORM_ADMIN = role('Platform admin', ADMIN_PERMISSIONS);
const PRODUCT_ADMIN = role('Product admin', ['core.users.view']);
const ANALYST = role('Analyst', []);

function member(over: Partial<Member>): Member {
  return {
    id: `a-${over.userId ?? 'x'}`,
    userId: '00000000-0000-4000-8000-0000000000b1',
    principalKind: 'user',
    principalId: over.userId ?? '00000000-0000-4000-8000-0000000000b1',
    displayName: 'Bob Ray',
    login: 'bob.ray@corp.example.com',
    domain: null,
    type: 'local_user',
    role: { id: ANALYST.id, name: ANALYST.name },
    scope: null,
    throughGroups: [],
    status: 'active',
    builtIn: false,
    mfaEnrolled: true,
    addedAt: '2026-11-01T09:00:00Z',
    lastSignInAt: null,
    canApproveFrom: null,
    version: 1,
    ...over,
  };
}

describe('Role management rules (settings-role-management.md §2.2, §2.3)', () => {
  const admin = session(ADMIN_PERMISSIONS);
  const roles = [PLATFORM_ADMIN, PRODUCT_ADMIN, ANALYST];

  it('TC-SETTINGS-ROLE-MANAGEMENT-02 gives a field error for no role, for Product admin with no module, and accepts a good request', () => {
    expect(addUserErrors({ displayName: 'Bob Ray', email: 'bob.ray@corp.example.com', role: undefined, modules: [] })).toEqual({ roleId: 'Select a role.' });
    expect(addUserErrors({ displayName: 'Bob Ray', email: 'bob.ray@corp.example.com', role: PRODUCT_ADMIN, modules: [] })).toEqual({ scope: 'Select at least one module.' });
    expect(addUserErrors({ displayName: ' ', email: 'not-an-email', role: ANALYST, modules: [] })).toEqual({
      displayName: "Enter the user's name.",
      email: 'Enter an email address such as name@company.com.',
    });
    expect(addUserErrors({ displayName: 'Bob Ray', email: 'bob.ray@corp.example.com', role: ANALYST, modules: [] })).toEqual({});
  });

  it('TC-SETTINGS-ROLE-MANAGEMENT-04 disables the built-in administrator and own row with the reasons', () => {
    const builtIn = member({ userId: ADMIN_ID, builtIn: true, role: { id: PLATFORM_ADMIN.id, name: PLATFORM_ADMIN.name } });
    expect(actionState('change-role', builtIn, admin, roles).reason).toBe("The built-in administrator can't be changed or removed.");
    expect(actionState('reset-password', builtIn, admin, roles).reason).toBe('The built-in administrator is reset on the server with Lepide.Admin.');
    const own = member({ userId: ME_ID });
    expect(actionState('remove', own, admin, roles).reason).toBe("You can't change your own access.");
    expect(actionState('reset-password', own, admin, roles).reason).toBeUndefined();
  });

  it('TC-SETTINGS-ROLE-MANAGEMENT-07 makes neither the built-in administrator nor the own row removable', () => {
    expect(removable(member({ userId: ADMIN_ID, builtIn: true }), admin, roles)).toBe(false);
    expect(removable(member({ userId: ME_ID }), admin, roles)).toBe(false);
    expect(removable(member({}), admin, roles)).toBe(true);
  });

  it('TC-SETTINGS-ROLE-MANAGEMENT-21 leaves out roles beyond the caller and disables their rows', () => {
    const limited = session(['core.users.view', 'core.users.manage', 'core.roles.view', 'core.roles.manage']);
    expect(givableRoles(roles, limited).map((r) => r.name)).not.toContain('Platform admin');
    const target = member({ role: { id: PLATFORM_ADMIN.id, name: PLATFORM_ADMIN.name } });
    for (const action of ['change-role', 'reset-password', 'reset-mfa', 'toggle', 'remove'] as const) {
      expect(actionState(action, target, limited, roles).reason).toBe("You can't change access that is greater than your own.");
    }
  });

  it('shows only Reset two-factor authentication and Unlock for a user through a group', () => {
    const through = member({ principalKind: 'group', throughGroups: ['Finance'], status: 'locked' });
    expect(actionState('change-role', through, admin, roles).shown).toBe(false);
    expect(actionState('remove', through, admin, roles).shown).toBe(false);
    expect(actionState('reset-mfa', through, admin, roles).shown).toBe(true);
    expect(actionState('unlock', through, admin, roles).shown).toBe(true);
  });
});

function json(body: unknown) {
  return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
}

function serve(current: Session, members: Member[]) {
  vi.stubGlobal('fetch', async (request: Request) => {
    const url = new URL(request.url);
    if (url.pathname === '/api/v1/session') return json(current);
    if (url.pathname === '/api/v1/role-assignments') return json({ items: members, total: members.length, totalIsEstimate: false, page: 1, pageSize: 10 });
    if (url.pathname === '/api/v1/roles') return json({ items: [PLATFORM_ADMIN, PRODUCT_ADMIN, ANALYST], nextCursor: null, total: 3 });
    if (url.pathname === '/api/v1/permissions') return json({ items: [], nextCursor: null, total: 0 });
    return new Response(null, { status: 404 });
  });
}

describe('Role management page', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('TC-SETTINGS-ROLE-MANAGEMENT-07 keeps Remove members disabled with no selection', async () => {
    serve(session(ADMIN_PERMISSIONS), [member({ userId: ADMIN_ID, builtIn: true, displayName: 'Administrator' }), member({})]);
    render(<App initialPath="/settings/role-management" />);

    expect(await screen.findByText('Bob Ray')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Remove members' })).toBeDisabled();
    expect(screen.getAllByText('2 members').length).toBeGreaterThan(0);
  });

  it('TC-SETTINGS-ROLE-MANAGEMENT-12 shows an Auditor the lists without add, remove or row actions', async () => {
    serve(session(['core.users.view', 'core.roles.view', 'core.api_keys.view']), [member({})]);
    render(<App initialPath="/settings/role-management" />);

    expect(await screen.findByText('Bob Ray')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add members' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Remove members' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Actions for/ })).not.toBeInTheDocument();
    const tabs = screen.getByRole('tablist', { name: 'Role management' });
    expect(within(tabs).getAllByRole('tab').map((t) => t.textContent?.replace(/\d+$/, ''))).toEqual(['Members', 'Roles', 'API keys']);
  });

  it('TC-SETTINGS-ROLE-MANAGEMENT-13 tells an Analyst they have no access', async () => {
    serve(session(['core.jobs.view']), []);
    render(<App initialPath="/settings/role-management" />);

    expect(await screen.findByText("You don't have access to this page")).toBeInTheDocument();
  });
});
