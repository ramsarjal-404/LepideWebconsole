import {
  Banner,
  Button,
  Checkbox,
  ConfirmDialog,
  Dropdown,
  EmptyState,
  Modal,
  NumberField,
  PageLoader,
  SetCard,
  SettingRow,
  TextAreaField,
  TextField,
  focusFirstError,
  useToast,
} from '@lepide/ds-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import { api, problemOf } from '../../../shared/api/client';
import { sessionKey } from '../../../shared/session/session';
import { LeaveGuard, SettingsPage } from '../../../shared/settings-layout/SettingsLayout';
import { allowListLines, firstInvalidLine, loadInstallationSettings, loadSettings, timeZoneOptions, type SettingItem } from './settingsApi';

const AUDIT_EVENTS = [
  { value: '3', label: '3 months' },
  { value: '6', label: '6 months' },
  { value: '12', label: '1 year' },
  { value: '24', label: '2 years' },
  { value: '36', label: '3 years' },
  { value: '60', label: '5 years' },
  { value: '84', label: '7 years' },
];
const AUDIT_LOG = AUDIT_EVENTS.filter((o) => Number(o.value) >= 12);
const periodLabel = (months: number) => AUDIT_EVENTS.find((o) => Number(o.value) === months)?.label ?? `${months} months`;

type Form = { organisationName: string; timeZone: string; auditEventsMonths: number; auditLogMonths: number };
type AllowList = { enabled: boolean; ranges: string[] };

const KEYS: Record<keyof Form, string> = {
  organisationName: 'core.organisation.name',
  timeZone: 'core.display.time_zone',
  auditEventsMonths: 'core.retention.audit_events_months',
  auditLogMonths: 'core.retention.audit_log_months',
};

function formOf(settings: Map<string, SettingItem>): Form {
  const value = <T,>(key: string) => settings.get(key)?.value as T;
  return {
    organisationName: value<string>(KEYS.organisationName) ?? '',
    timeZone: value<string>(KEYS.timeZone) ?? 'Etc/UTC',
    auditEventsMonths: value<number>(KEYS.auditEventsMonths) ?? 12,
    auditLogMonths: value<number>(KEYS.auditLogMonths) ?? 24,
  };
}

/** The confirm message when a retention period is shortened (settings-general.md §2.4). */
export function shortenMessage(saved: Form, form: Form): string | null {
  const parts: string[] = [];
  if (form.auditEventsMonths < saved.auditEventsMonths) {
    parts.push(`Audit events older than ${periodLabel(form.auditEventsMonths)} will be deleted permanently at the next nightly run.`);
  }

  if (form.auditLogMonths < saved.auditLogMonths) {
    parts.push(`Platform audit log entries older than ${periodLabel(form.auditLogMonths)} will be deleted permanently at the next nightly run.`);
  }

  return parts.length ? parts.join(' ') : null;
}

export function organisationNameError(name: string): string | null {
  const trimmed = name.trim();
  return trimmed.length === 0 || trimmed.length > 100 ? "Enter the organisation's name." : null;
}

/** `/settings/general` (settings-general.md). */
export function GeneralSettingsPage() {
  const session = useCurrentSession();
  const toast = useToast();
  const queryClient = useQueryClient();
  const can = (key: string) => session.permissions.includes(key);
  const showLogging = session.deployment.profile === 'self_hosted' && session.deployment.primaryTenant && can('core.installation.view');

  const settings = useQuery({ queryKey: ['settings', 'core.'], queryFn: () => loadSettings('core.') });
  const installation = useQuery({ queryKey: ['installation-settings'], queryFn: loadInstallationSettings, enabled: showLogging });
  const savedZone = settings.data?.get('core.display.time_zone')?.value as string | undefined;
  const zones = useMemo(() => timeZoneOptions(new Date(), savedZone), [savedZone]);

  const saved = useMemo(() => (settings.data ? formOf(settings.data) : null), [settings.data]);
  const [form, setForm] = useState<Form | null>(null);
  const [nameError, setNameError] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [allowListOpen, setAllowListOpen] = useState(false);
  const saveButton = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (saved) {
      setForm(saved);
    }
  }, [saved]);

  const dirty = !!form && !!saved && (Object.keys(KEYS) as (keyof Form)[]).some((k) => form[k] !== saved[k]);

  if (settings.isError) {
    return (
      <SettingsPage section="general">
        <EmptyState tone="error" title="Settings couldn't load" message="Check your connection, then try again." action={<Button onClick={() => void settings.refetch()}>Try again</Button>} />
      </SettingsPage>
    );
  }

  if (!settings.data || !form || !saved) {
    return (
      <SettingsPage section="general">
        <PageLoader text="Loading settings" />
      </SettingsPage>
    );
  }

  const settingsData = settings.data;
  const allowList = (settingsData.get('core.security.ip_allow_list')?.value as AllowList | undefined) ?? { enabled: false, ranges: [] };
  const canManage = can('core.settings.manage');
  const set = <K extends keyof Form>(key: K, value: Form[K]) => setForm((f) => (f ? { ...f, [key]: value } : f));

  function startSave() {
    const error = organisationNameError(form!.organisationName);
    setNameError(error);
    if (error) {
      focusFirstError();
      return;
    }

    const message = shortenMessage(saved!, form!);
    if (message) {
      setConfirm(message);
      return;
    }

    void save();
  }

  async function save() {
    setSaving(true);
    try {
      const items = (Object.keys(KEYS) as (keyof Form)[])
        .filter((k) => form![k] !== saved![k])
        .map((k) => ({ key: KEYS[k], value: (k === 'organisationName' ? form![k].trim() : form![k]) as unknown, version: settingsData.get(KEYS[k])?.version ?? 0 }));
      const result = await api.PATCH('/api/v1/settings', { body: { items: items as never } });
      if (result.data) {
        setConfirm(null);
        await queryClient.invalidateQueries({ queryKey: ['settings'] });
        await queryClient.invalidateQueries({ queryKey: sessionKey });
        toast({ variant: 'success', title: 'Settings saved', message: 'Your changes apply now.' });
        return;
      }

      const problem = problemOf(result.error, result.response);
      setConfirm(null);
      if (problem.status === 422 && problem.errors?.[KEYS.organisationName]) {
        setNameError(problem.errors[KEYS.organisationName]![0]!);
        focusFirstError();
      } else if (problem.code === 'conflict.version') {
        toast({
          variant: 'error',
          title: 'Settings not saved',
          message: 'Someone else changed this. Reload to see the latest version.',
          actions: [{ label: 'Reload', onClick: () => void queryClient.invalidateQueries({ queryKey: ['settings'] }) }],
          anchor: saveButton.current,
        });
      } else {
        toast({ variant: 'error', title: 'Settings not saved', message: problem.detail ?? 'Something went wrong. Try again.', anchor: saveButton.current });
      }
    } catch {
      toast({ variant: 'error', title: 'Settings not saved', message: 'Something went wrong. Try again.', anchor: saveButton.current });
    } finally {
      setSaving(false);
    }
  }

  return (
    <SettingsPage section="general">
      <LeaveGuard dirty={dirty} />
      <SetCard form>
        <SettingRow title="Organisation name" help="Shown on emailed reports and notifications.">
          <TextField
            aria-label="Organisation name"
            value={form.organisationName}
            maxLength={100}
            disabled={!canManage}
            error={nameError}
            onChange={(v) => {
              set('organisationName', v);
              setNameError(null);
            }}
          />
        </SettingRow>
        <SettingRow
          title="IP allow list"
          help={allowList.enabled ? `On. ${allowList.ranges.length} ${allowList.ranges.length === 1 ? 'address or range' : 'addresses or ranges'}.` : 'Off. Access is allowed from any address.'}
        >
          {can('core.security.manage') && (
            <Button icon="settings" onClick={() => setAllowListOpen(true)}>
              Configure
            </Button>
          )}
        </SettingRow>
      </SetCard>

      <SetCard title="Display settings" form>
        <SettingRow title="Time zone" help="Dates and times across the console and in exports use this zone. 'Today' in a date range means today in this zone.">
          <Dropdown ariaLabel="Time zone" search value={form.timeZone} options={zones} disabled={!canManage} onChange={(v) => set('timeZone', v)} />
        </SettingRow>
      </SetCard>

      <SetCard title="Retention settings" form>
        <SettingRow title="Keep audit events for" help="Older events are deleted each night.">
          <Dropdown
            ariaLabel="Keep audit events for"
            value={String(form.auditEventsMonths)}
            options={AUDIT_EVENTS}
            disabled={!canManage}
            onChange={(v) => set('auditEventsMonths', Number(v))}
          />
        </SettingRow>
        <SettingRow title="Keep the platform audit log for" help="The record of what was done in this console.">
          <Dropdown
            ariaLabel="Keep the platform audit log for"
            value={String(form.auditLogMonths)}
            options={AUDIT_LOG}
            disabled={!canManage}
            onChange={(v) => set('auditLogMonths', Number(v))}
          />
        </SettingRow>
      </SetCard>

      {showLogging &&
        (installation.isError ? (
          <Banner tone="error" action={<Button size="sm" onClick={() => void installation.refetch()}>Try again</Button>}>
            Logging settings couldn't load.
          </Banner>
        ) : installation.data ? (
          <LoggingCards settings={installation.data} canManage={can('core.installation.manage')} />
        ) : null)}

      {canManage && (
        <SetCard
          footer={
            <Button ref={saveButton} variant="primary" disabled={!dirty} loading={saving} onClick={startSave}>
              Save settings
            </Button>
          }
        />
      )}

      <ConfirmDialog
        open={confirm !== null}
        onClose={() => setConfirm(null)}
        onConfirm={() => save()}
        busy={saving}
        title="Shorten retention?"
        message={confirm ?? ''}
        confirmLabel="Save settings"
      />
      <AllowListDialog open={allowListOpen} onClose={() => setAllowListOpen(false)} current={allowList} version={settingsData.get('core.security.ip_allow_list')?.version ?? 0} />
    </SettingsPage>
  );
}

/** The IP allow list dialog (settings-general.md §2.3). It saves on its own. */
function AllowListDialog({ open, onClose, current, version }: { open: boolean; onClose: () => void; current: AllowList; version: number }) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [enabled, setEnabled] = useState(current.enabled);
  const [text, setText] = useState(current.ranges.join('\n'));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) {
      setEnabled(current.enabled);
      setText(current.ranges.join('\n'));
      setError(null);
    }
  }, [open, current]);

  async function submit() {
    const lines = allowListLines(text);
    const invalid = firstInvalidLine(text);
    const message =
      invalid !== null
        ? `Line ${invalid} is not a valid address or range.`
        : enabled && lines.length === 0
          ? 'Add at least one address or range.'
          : lines.length > 100
            ? 'Enter up to 100 addresses or ranges.'
            : null;
    setError(message);
    if (message) {
      focusFirstError();
      return;
    }

    setBusy(true);
    try {
      const result = await api.PUT('/api/v1/settings/{key}', {
        params: { path: { key: 'core.security.ip_allow_list' } },
        body: { value: { enabled, ranges: lines } as never, version },
      });
      if (result.data) {
        await queryClient.invalidateQueries({ queryKey: ['settings'] });
        toast({
          variant: 'success',
          title: 'IP allow list saved',
          message: enabled ? 'Access is now limited to the listed addresses.' : 'Access is allowed from any address.',
        });
        onClose();
        return;
      }

      const problem = problemOf(result.error, result.response);
      setError(problem.errors?.value?.[0] ?? problem.detail ?? 'Something went wrong. Try again.');
      focusFirstError();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      icon="shield"
      title="IP allow list"
      subtitle="Limit console and API access to the addresses you list. Collectors are not affected."
      onSubmit={() => void submit()}
      footer={
        <>
          <Button type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" loading={busy}>
            Save allow list
          </Button>
        </>
      }
    >
      <Checkbox checked={enabled} onChange={setEnabled} label="Allow access only from the addresses below" />
      <TextAreaField
        label="Allowed addresses"
        help="One address or range per line, for example 203.0.113.0/24."
        rows={6}
        value={text}
        error={error}
        onChange={(v) => {
          setText(v);
          setError(null);
        }}
      />
    </Modal>
  );
}

type InstallationMap = Awaited<ReturnType<typeof loadInstallationSettings>>;

/** The two logging cards (settings-general.md §2.2, §2.4): installation settings with buttons of their own. */
function LoggingCards({ settings, canManage }: { settings: InstallationMap; canManage: boolean }) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const value = <T,>(key: string) => settings.get(key)?.value as T;
  const savedSize = value<number>('installation.logging.max_file_size_mb') ?? 15;
  const savedDays = value<number>('installation.logging.retention_days') ?? 30;
  const savedEnabled = value<boolean>('installation.logging.retention_enabled') ?? true;
  const [editing, setEditing] = useState(false);
  const [size, setSize] = useState<number | ''>(savedSize);
  const [sizeError, setSizeError] = useState<string | null>(null);
  const [days, setDays] = useState<number | ''>(savedDays);
  const [daysError, setDaysError] = useState<string | null>(null);
  const [enabled, setEnabled] = useState(savedEnabled);
  const [busy, setBusy] = useState<'size' | 'retention' | null>(null);

  async function patch(items: { key: string; value: unknown }[]) {
    const result = await api.PATCH('/api/v1/installation/settings', {
      body: { items: items.map((i) => ({ ...i, version: settings.get(i.key)?.version ?? 0 })) as never },
    });
    if (!result.data) {
      throw problemOf(result.error, result.response);
    }

    await queryClient.invalidateQueries({ queryKey: ['installation-settings'] });
  }

  async function saveSize() {
    if (size === '' || !Number.isInteger(size) || size < 1 || size > 1024) {
      setSizeError('Enter a size from 1 to 1,024 MB.');
      focusFirstError();
      return;
    }

    setBusy('size');
    try {
      await patch([{ key: 'installation.logging.max_file_size_mb', value: size }]);
      setEditing(false);
      toast({ variant: 'success', title: 'Logging settings saved', message: 'New log files use the new size.' });
    } catch {
      toast({ variant: 'error', title: 'Logging settings not saved', message: 'Something went wrong. Try again.' });
    } finally {
      setBusy(null);
    }
  }

  async function saveRetention() {
    if (enabled && (days === '' || !Number.isInteger(days) || days < 1 || days > 365)) {
      setDaysError('Enter a number of days from 1 to 365.');
      focusFirstError();
      return;
    }

    setBusy('retention');
    try {
      await patch([
        { key: 'installation.logging.retention_enabled', value: enabled },
        { key: 'installation.logging.retention_days', value: days === '' ? savedDays : days },
      ]);
      toast({
        variant: 'success',
        title: 'Log retention updated',
        message: enabled ? 'Older diagnostic log files are deleted each night.' : 'Diagnostic log files are kept until you delete them.',
      });
    } catch {
      toast({ variant: 'error', title: 'Log retention not updated', message: 'Something went wrong. Try again.' });
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <SetCard
        title="Logging system configuration"
        form
        actions={
          canManage && !editing ? (
            <Button size="sm" icon="lock" onClick={() => setEditing(true)}>
              Open to edit
            </Button>
          ) : undefined
        }
        footer={
          editing ? (
            <>
              <Button
                onClick={() => {
                  setSize(savedSize);
                  setSizeError(null);
                  setEditing(false);
                }}
              >
                Cancel
              </Button>
              <Button loading={busy === 'size'} onClick={() => void saveSize()}>
                Save logging settings
              </Button>
            </>
          ) : undefined
        }
      >
        <SettingRow title="Log directory path" help="Set when the product is installed.">
          <code>{value<string>('installation.logging.directory')}</code>
        </SettingRow>
        <SettingRow title={<label htmlFor="logging-max-file-size">Max file size</label>}>
          <NumberField
            id="logging-max-file-size"
            value={size}
            min={1}
            max={1024}
            suffix="MB"
            disabled={!editing}
            error={sizeError}
            onChange={(v) => {
              setSize(v);
              setSizeError(null);
            }}
          />
        </SettingRow>
      </SetCard>
      <SetCard title="Retention log configuration" form>
        <SettingRow title={<label htmlFor="logging-retention-days">Retention days</label>} help="Diagnostic log files older than this are deleted.">
          <div className="row row--wrap">
            <NumberField
              id="logging-retention-days"
              value={days}
              min={1}
              max={365}
              suffix="days"
              disabled={!canManage || !enabled}
              error={daysError}
              onChange={(v) => {
                setDays(v);
                setDaysError(null);
              }}
            />
            <Checkbox checked={enabled} onChange={setEnabled} disabled={!canManage} label="Enable time retention" />
            {canManage && (
              <Button disabled={days === savedDays && enabled === savedEnabled} loading={busy === 'retention'} onClick={() => void saveRetention()}>
                Update retention
              </Button>
            )}
          </div>
        </SettingRow>
      </SetCard>
    </>
  );
}
