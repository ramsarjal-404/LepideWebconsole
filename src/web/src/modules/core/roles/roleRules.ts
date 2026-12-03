import type { components } from '../../../shared/api/schema';
import type { Session } from '../../../shared/session/session';

export type Member = components['schemas']['MemberItem'];
export type Role = components['schemas']['RoleItem'];
export type Permission = components['schemas']['PermissionItem'];
export type ApiKey = components['schemas']['ApiKeyItem'];

/** The roles the signed-in user may give: those whose permissions they hold themselves, built-in first (settings-role-management.md §2.3). */
export function givableRoles(roles: readonly Role[], session: Session): Role[] {
  const held = new Set(session.permissions);
  return roles
    .filter((r) => r.permissionKeys.every((k) => held.has(k)))
    .sort((a, b) => Number(b.builtIn) - Number(a.builtIn) || a.name.localeCompare(b.name));
}

export const isProductAdmin = (role: Role | undefined) => role?.name === 'Product admin' && role.builtIn;

/** "Product admin (Auditor, Trust)" with a scope; otherwise the role name (§3). */
export function roleLabel(member: Member, moduleNames: Record<string, string>): string {
  const modules = member.scope?.modules ?? [];
  return modules.length ? `${member.role.name} (${modules.map((m) => moduleNames[m] ?? m).join(', ')})` : member.role.name;
}

export const TYPE_LABELS: Record<string, string> = {
  local_user: 'Local user',
  directory_user: 'Directory user',
  directory_group: 'Directory group',
  sso_user: 'Single sign-on user',
};

export type MemberAction = 'change-role' | 'reset-password' | 'reset-mfa' | 'unlock' | 'toggle' | 'remove';

/**
 * Whether an action is available for a row, and why not (§2.2): the built-in administrator, the signed-in user's own row and a member
 * whose access is greater than the signed-in user's have items shown disabled with a reason.
 */
export function actionState(action: MemberAction, member: Member, session: Session, roles: readonly Role[]): { shown: boolean; reason?: string } {
  const throughGroup = member.throughGroups.length > 0 && member.principalKind !== 'user';
  if (throughGroup && action !== 'reset-mfa' && action !== 'unlock') {
    return { shown: false };
  }

  if (action === 'reset-password' && member.type !== 'local_user') {
    return { shown: false };
  }

  if (action === 'reset-mfa' && !member.mfaEnrolled) {
    return { shown: false };
  }

  if (action === 'unlock') {
    return { shown: member.status === 'locked' };
  }

  const changesAccess = action === 'change-role' || action === 'toggle' || action === 'remove';
  if (member.builtIn) {
    return {
      shown: true,
      reason: changesAccess ? "The built-in administrator can't be changed or removed." : 'The built-in administrator is reset on the server with Lepide.Admin.',
    };
  }

  if (changesAccess && member.userId === session.user?.id) {
    return { shown: true, reason: "You can't change your own access." };
  }

  const role = roles.find((r) => r.id === member.role.id);
  const held = new Set(session.permissions);
  if (role && !role.permissionKeys.every((k) => held.has(k))) {
    return { shown: true, reason: "You can't change access that is greater than your own." };
  }

  return { shown: true };
}

/** A member the signed-in user may remove (the bulk action leaves the others as they are, §2.6). */
export const removable = (member: Member, session: Session, roles: readonly Role[]) => {
  const state = actionState('remove', member, session, roles);
  return state.shown && !state.reason;
};

/** The Add local user dialog's checks (§2.3), in field order; an empty result means the request may be sent. */
export function addUserErrors(input: { displayName: string; email: string; role: Role | undefined; modules: readonly string[] }): Record<string, string> {
  const found: Record<string, string> = {};
  const name = input.displayName.trim();
  const email = input.email.trim();
  if (!name || name.length > 100) found.displayName = "Enter the user's name.";
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 254) found.email = 'Enter an email address such as name@company.com.';
  if (!input.role) found.roleId = 'Select a role.';
  if (isProductAdmin(input.role) && input.modules.length === 0) found.scope = 'Select at least one module.';
  return found;
}
