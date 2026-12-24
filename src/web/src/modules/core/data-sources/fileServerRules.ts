import type { StatusTone } from '@lepide/ds-react';
import type { AgentStatus, AuditingStatus, BulkResult, FileServerSource, KindSummary, Member, UserGroup } from './dataSourcesApi';

/**
 * The rules of the file server screens that do not need the page: words and tones, field checks, bulk results, summaries and the grouped
 * user rows. Each function names the section of its specification.
 */

const n = (value: number) => value.toLocaleString('en-GB');

// ---- Add data source (settings-add-data-source.md §2) ----

export const KIND_LABELS: Record<string, string> = {
  active_directory: 'Active Directory',
  windows_file_server: 'File server',
  entra_id: 'Entra ID',
  microsoft_365: 'Microsoft 365',
};

export const KIND_ROUTES: Record<string, string> = {
  active_directory: '/settings/add-data-source/active-directory',
  windows_file_server: '/settings/add-data-source/file-server',
};

/** "2 configured · 1 failed", "3 configured", "Not configured yet". */
export function tileDescription(kind: Pick<KindSummary, 'configured' | 'failed'>): string {
  if (kind.configured < 1) {
    return 'Not configured yet';
  }

  return `${n(kind.configured)} configured` + (kind.failed > 0 ? ` · ${n(kind.failed)} failed` : '');
}

/** The Data source card's tiles: on-premises kinds that are available and licensed, in the card's order. */
export function dataSourceTiles(kinds: KindSummary[]): { value: string; label: string; description: string }[] {
  return ['active_directory', 'windows_file_server']
    .map((kind) => kinds.find((k) => k.kind === kind))
    .filter((k): k is KindSummary => !!k && k.available && k.licensed)
    .map((k) => ({ value: k.kind, label: KIND_LABELS[k.kind]!, description: tileDescription(k) }));
}

/** Search over a tile's title and second line, without regard to case (§2 "Search"). */
export function matchesTile(tile: { label: string; description: string }, text: string): boolean {
  const q = text.trim().toLowerCase();
  return !q || tile.label.toLowerCase().includes(q) || tile.description.toLowerCase().includes(q);
}

// ---- File servers (settings-add-data-source-file-server.md §2.2) ----

export const AGENT_STATUS: Record<AgentStatus, { word: string; tone: StatusTone }> = {
  not_installed: { word: 'Not installed', tone: 'none' },
  enrolling: { word: 'In progress', tone: 'info' },
  installed: { word: 'Installed', tone: 'good' },
  offline: { word: 'Offline', tone: 'bad' },
  updating: { word: 'In progress', tone: 'info' },
  update_failed: { word: 'Failed', tone: 'bad' },
};

export const AUDITING_STATUS: Record<AuditingStatus, { word: string; tone: StatusTone }> = {
  configuring: { word: 'Configuring', tone: 'info' },
  running: { word: 'Running', tone: 'good' },
  degraded: { word: 'Degraded', tone: 'warn' },
  failed: { word: 'Failed', tone: 'bad' },
  stopped: { word: 'Stopped', tone: 'none' },
};

/** The agent status tooltip: the expiry of a waiting command, or the reason of a failed update. */
export function agentTip(fs: FileServerSource['fileServer'], formatTime: (iso: string) => string): string | undefined {
  if (fs.agentStatus === 'enrolling' && fs.enrolmentTokenExpiresAt) {
    return `Waiting for the collector. The command expires on ${formatTime(fs.enrolmentTokenExpiresAt)}.`;
  }

  return fs.agentStatus === 'update_failed' ? (fs.agentStatusDetail ?? undefined) : undefined;
}

/** GR-4: the list polls while any row is In progress or Configuring (TC-…-FILE-SERVER-14). */
export function needsPolling(rows: FileServerSource[]): boolean {
  return rows.some((r) => ['enrolling', 'updating'].includes(r.fileServer.agentStatus) || r.fileServer.auditingStatus === 'configuring');
}

export type BulkCommand = 'start' | 'stop' | 'remove' | 'uninstall_agent' | 'update_agent';

/** §2.3: why a row is skipped by a bulk command, or null when the command applies to it. */
export function skipReason(command: BulkCommand, row: FileServerSource): string | null {
  const fs = row.fileServer;
  switch (command) {
    case 'start':
      if (fs.agentStatus === 'not_installed' || fs.agentStatus === 'enrolling') return 'Install the agent first';
      return fs.auditingStatus === 'stopped' ? null : 'Already running';
    case 'stop':
      return fs.auditingStatus === 'stopped' ? 'Already stopped' : null;
    case 'uninstall_agent':
      return fs.agentStatus === 'not_installed' ? 'No agent is installed' : null;
    case 'update_agent':
      if (fs.agentStatus === 'not_installed' || fs.agentStatus === 'enrolling') return 'No agent is installed';
      if (fs.agentStatus === 'offline') return 'The collector is offline';
      if (fs.agentStatus === 'updating') return 'Already being updated';
      return null;
    case 'remove':
      return null;
  }
}

const DONE: Record<BulkCommand, [string, string]> = {
  start: ['Auditing started on', 'started'],
  stop: ['Auditing stopped on', 'stopped'],
  remove: ['Removed', 'removed'],
  uninstall_agent: ['Agent uninstalled from', 'updated'],
  update_agent: ['Agent update started on', 'updated'],
};

/** A reason only the server knows, such as the versions: in the words of §2.3 where it has them. */
function serverReason(detail: string | null | undefined): string {
  if (detail === 'The collector is already up to date.') return 'Already up to date';
  return detail ? detail.replace(/\.$/, '') : 'Not applicable to this file server';
}

/** §2.3: the updates that ended between two loads of the list, for the toast to whoever is still here. */
export function finishedUpdates(before: FileServerSource[], after: FileServerSource[]): { host: string; failed: string | null }[] {
  const updating = new Set(before.filter((r) => r.fileServer.agentStatus === 'updating').map((r) => r.id));
  return after
    .filter((r) => updating.has(r.id) && ['installed', 'update_failed'].includes(r.fileServer.agentStatus))
    .map(({ fileServer: fs }) => ({ host: fs.host, failed: fs.agentStatus === 'update_failed' ? (fs.agentStatusDetail ?? 'The agent could not be updated.') : null }));
}

export type BulkLine = { host: string; outcome: 'succeeded' | 'skipped' | 'failed'; reason: string | null };

/**
 * §2.3: one line per row and the toast. A result with `conflict.state` is a skip, named with the row's reason; skips are left out of the
 * counts. All counted rows succeeded: a success toast; otherwise "{x} of {n} file servers updated. {y} failed."
 */
export function bulkReport(command: BulkCommand, rows: FileServerSource[], results: BulkResult[]): { lines: BulkLine[]; variant: 'success' | 'warning'; message: string } {
  const byId = new Map(rows.map((r) => [r.id, r]));
  const lines: BulkLine[] = results.map((r) => {
    const row = byId.get(r.id);
    const host = row?.fileServer.host ?? r.id;
    if (r.status === 'succeeded') return { host, outcome: 'succeeded', reason: null };
    if (r.error === 'conflict.state') return { host, outcome: 'skipped', reason: (row && skipReason(command, row)) ?? serverReason(r.detail) };
    if (r.error === 'not_found.data_source') return { host, outcome: 'failed', reason: 'The file server no longer exists' };
    if (r.error === 'not_found.collector_installer' && r.detail) return { host, outcome: 'failed', reason: r.detail };
    return { host, outcome: 'failed', reason: 'The change could not be made' };
  });
  const ok = lines.filter((l) => l.outcome === 'succeeded').length;
  const failed = lines.filter((l) => l.outcome === 'failed').length;
  const counted = ok + failed;
  const noun = (count: number) => (count === 1 ? 'file server' : 'file servers');
  if (failed === 0) {
    return { lines, variant: 'success', message: `${DONE[command][0]} ${n(ok)} ${noun(ok)}` };
  }

  return { lines, variant: 'warning', message: `${n(ok)} of ${n(counted)} ${noun(counted)} ${DONE[command][1]}. ${n(failed)} failed.` };
}

/** "Read 12,400 · dropped by fixed rules 9,100 · dropped by your rules 2,950", or the no-report line (§2.6). */
export function countsLine(counts: { read?: number; droppedFixed?: number; droppedByPolicy?: number } | null | undefined): string {
  if (!counts || counts.read === undefined) {
    return 'No report from the collector yet';
  }

  return `Read ${n(counts.read)} · dropped by fixed rules ${n(counts.droppedFixed ?? 0)} · dropped by your rules ${n(counts.droppedByPolicy ?? 0)}`;
}

/** The Add file server dialog's fields (§2.4). */
export type FileServerForm = { host: string; mode: 'new' | 'existing'; collectorId: string; account: string; password: string; policyId: string; startNow: boolean };

const HOST = /^(?=.{1,255}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

/** §2.4 field rules; `existing` hosts are compared without case. With `modify`, the host is read-only and the password optional. */
export function fileServerErrors(form: FileServerForm, existing: string[], modify = false): Partial<Record<keyof FileServerForm, string>> {
  const errors: Partial<Record<keyof FileServerForm, string>> = {};
  const host = form.host.trim();
  if (!modify) {
    if (!host || !(HOST.test(host) || IPV4.test(host) || /^[0-9a-f:]+$/i.test(host))) {
      errors.host = "Enter the file server's name or IP address.";
    } else if (existing.some((h) => h.toLowerCase() === host.toLowerCase())) {
      errors.host = 'This file server is already added.';
    }
  }

  if (form.mode === 'existing') {
    if (!form.collectorId) {
      errors.collectorId = 'Choose a collector.';
    }

    const account = form.account.trim();
    const shortHost = host.split('.')[0]!.toLowerCase();
    if (!account || !(/^[^@\s\\]+@[^@\s\\]+\.[^@\s\\]+$/.test(account) || /^[^\\\s@]+\\[^\\\s@]+$/.test(account))) {
      errors.account = 'Enter the account as user@domain or DOMAIN\\user.';
    } else if (account.includes('\\') && account.split('\\')[0]!.toLowerCase() === shortHost) {
      errors.account = 'Use a domain account. A file server in a workgroup needs its own collector.';
    }

    if ((!modify && !form.password) || form.password.length > 256) {
      errors.password = 'Enter the password.';
    }
  }

  return errors;
}

/** §2.3: an action is enabled with at least one row ticked; Modify needs exactly one. */
export function actionsState(selected: number): { enabled: boolean; modifyEnabled: boolean; hint: string } {
  return { enabled: selected > 0, modifyEnabled: selected === 1, hint: selected > 0 ? `${n(selected)} selected` : 'Select one or more file servers.' };
}

// ---- Audit rules and policies (settings-add-data-source-file-server-rules.md §2.1) ----

export type RuleForm = {
  name: string;
  policyId: string;
  action: 'include' | 'exclude';
  paths: string;
  fileTypes: string;
  processes: string;
  operations: string[];
  usersMode: 'all' | 'selected';
  userGroupIds: string[];
  enabled: boolean;
};

export const OPERATIONS = [
  { value: 'read', label: 'Read' },
  { value: 'create', label: 'Create' },
  { value: 'modify', label: 'Modify' },
  { value: 'delete', label: 'Delete' },
  { value: 'rename', label: 'Rename' },
  { value: 'move', label: 'Move' },
  { value: 'permission_change', label: 'Permission change' },
  { value: 'owner_change', label: 'Owner change' },
];

export const lines = (text: string) => text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
export const commaList = (text: string) => text.split(',').map((l) => l.trim()).filter(Boolean);

/** §2.1 field rules, then the rule that an Exclude rule must narrow something. `names` are the other rules' names. */
export function ruleErrors(form: RuleForm, names: string[]): Partial<Record<keyof RuleForm, string>> {
  const errors: Partial<Record<keyof RuleForm, string>> = {};
  const name = form.name.trim();
  if (!name || name.length > 100) {
    errors.name = 'Enter a name for the rule.';
  } else if (names.some((other) => other.toLowerCase() === name.toLowerCase())) {
    errors.name = 'A rule with this name already exists.';
  }

  if (!form.policyId) {
    errors.policyId = 'Choose a policy.';
  }

  const paths = lines(form.paths);
  if (paths.length > 100 || paths.some((p) => !p.startsWith('\\\\') || p.length > 1024)) {
    errors.paths = 'Each path must start with \\\\, for example \\\\fs01\\Finance\\*.';
  }

  const types = commaList(form.fileTypes);
  if (types.length > 50 || types.some((t) => t.length > 100 || /[\\/]/.test(t))) {
    errors.fileTypes = 'Enter file name patterns such as *.tmp, separated by commas.';
  }

  const processes = commaList(form.processes);
  if (processes.length > 50 || processes.some((t) => t.length > 100 || /[\\/:]/.test(t))) {
    errors.processes = 'Enter program file names such as backup.exe, separated by commas.';
  }

  if (form.usersMode === 'selected' && form.userGroupIds.length === 0) {
    errors.userGroupIds = 'Choose at least one user group.';
  }

  const narrows = paths.length || types.length || processes.length || form.operations.length || form.usersMode === 'selected';
  if (form.action === 'exclude' && !narrows && !errors.paths) {
    errors.paths = 'An exclude rule needs at least one path, file type, process, operation or user group. Without one it would stop all auditing.';
  }

  return errors;
}

/** "All users", or up to two group names then "+{n}" with the rest in the tooltip (§2.1, TC-…-RULES-12). */
export function ruleUsers(usersMode: string, groups: { name: string }[]): { text: string; tip?: string } {
  if (usersMode !== 'selected' || groups.length === 0) {
    return { text: 'All users' };
  }

  const names = groups.map((g) => g.name);
  if (names.length <= 2) {
    return { text: names.join(', ') };
  }

  return { text: `${names.slice(0, 2).join(', ')} +${names.length - 2}`, tip: names.slice(2).join(', ') };
}

/** Up to ten names for a count's tooltip. */
export function tipList(names: string[]): string | undefined {
  if (names.length === 0) return undefined;
  return names.length > 10 ? `${names.slice(0, 10).join(', ')} and ${n(names.length - 10)} more` : names.join(', ');
}

// ---- User groups (settings-add-data-source-file-server-users.md §2) ----

export const USER_TYPES: Record<Member['userType'], string> = {
  domain_user: 'Domain user',
  domain_group: 'Domain group',
  local_user: 'Local user',
  local_group: 'Local group',
};

export type GroupRow =
  | { type: 'group'; key: string; group: UserGroup; expanded: boolean }
  | { type: 'user'; key: string; group: UserGroup; member: Member }
  | { type: 'more'; key: string; group: UserGroup; more: number };

export const GROUPS_PER_PAGE = 25;
export const USERS_PER_GROUP = 50;

/**
 * §2.1: groups in name order, each followed by its users (the first 50, then "and {n} more"). Search matches the group's name or its users'
 * accounts and display names; a group whose name does not match lists only its matching users. Paged by group, 25 a page.
 */
export function groupRows(groups: UserGroup[], search: string, collapsed: Set<string>, page: number): { rows: GroupRow[]; groupCount: number } {
  const q = search.trim().toLowerCase();
  const matchMember = (m: Member) => [m.account, m.name, m.displayName ?? ''].some((v) => v.toLowerCase().includes(q));
  const shown = [...groups]
    .sort((a, b) => a.name.localeCompare(b.name, 'en', { sensitivity: 'base' }))
    .map((g) => {
      if (!q || g.name.toLowerCase().includes(q)) return { group: g, members: g.members };
      return { group: g, members: g.members.filter(matchMember) };
    })
    .filter((x) => !q || x.group.name.toLowerCase().includes(q) || x.members.length > 0);

  const rows: GroupRow[] = [];
  for (const { group, members } of shown.slice((page - 1) * GROUPS_PER_PAGE, page * GROUPS_PER_PAGE)) {
    const expanded = !collapsed.has(group.id);
    rows.push({ type: 'group', key: `g:${group.id}`, group, expanded });
    if (!expanded) continue;
    for (const member of members.slice(0, USERS_PER_GROUP)) {
      rows.push({ type: 'user', key: `u:${group.id}:${member.identityId}`, group, member });
    }

    if (members.length > USERS_PER_GROUP) {
      rows.push({ type: 'more', key: `m:${group.id}`, group, more: members.length - USERS_PER_GROUP });
    }
  }

  return { rows, groupCount: shown.length };
}

/** The Add user group dialog's checks (§2.2). `names` are the other groups' names. */
export function userGroupErrors(form: { name: string; description: string; members: unknown[] }, names: string[]): { name?: string; description?: string; members?: string } {
  const errors: { name?: string; description?: string; members?: string } = {};
  const name = form.name.trim();
  if (!name || name.length > 100) {
    errors.name = 'Enter a name for the group.';
  } else if (names.some((other) => other.toLowerCase() === name.toLowerCase())) {
    errors.name = 'A user group with this name already exists.';
  }

  if (form.description.length > 500) {
    errors.description = 'Enter up to 500 characters.';
  }

  if (form.members.length === 0) {
    errors.members = 'Add at least one user.';
  } else if (form.members.length > 1000) {
    errors.members = 'A group can hold up to 1,000 users.';
  }

  return errors;
}

/** Adds picked identities to the list, each once (TC-…-USERS-05). */
export function addOnce<T extends { identityId: string }>(list: T[], picked: T[]): T[] {
  const seen = new Set(list.map((m) => m.identityId));
  return [...list, ...picked.filter((p) => !seen.has(p.identityId) && seen.add(p.identityId))];
}

// ---- General settings (settings-add-data-source-file-server-general.md §2.2) ----

/** "Enter a whole number from 1 to 500." for anything but a whole number in range. */
export function bufferLimitError(value: number | ''): string | null {
  return value === '' || !Number.isInteger(value) || value < 1 || value > 500 ? 'Enter a whole number from 1 to 500.' : null;
}

/** A Chip "Expiring" when 30 days or fewer remain before the certificate's end. */
export function certificateExpiring(notAfter: string, now: Date = new Date()): boolean {
  return new Date(notAfter).getTime() - now.getTime() <= 30 * 24 * 60 * 60 * 1000;
}
