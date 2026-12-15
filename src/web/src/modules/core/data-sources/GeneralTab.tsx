import { Banner, Button, Card, Checkbox, Chip, EmptyState, Field, IconButton, KeyValues, NumberField, PageLoader, SetCard, VerticalTabs, focusFirstError, fmtDate, useToast } from '@lepide/ds-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import { LeaveGuard } from '../../../shared/settings-layout/SettingsLayout';
import { ProblemError, get, put, type CollectorSettings, type ConnectionInfo } from './dataSourcesApi';
import { FileServerFrame, SectionIntro } from './FileServerFrame';
import { bufferLimitError, certificateExpiring } from './fileServerRules';

type Setting = { value: CollectorSettings; version: number };

/** `/settings/add-data-source/file-server/general` (settings-add-data-source-file-server-general.md), `?section=connection|settings`. */
export function GeneralTab() {
  const [params, setParams] = useSearchParams();
  const section = params.get('section') === 'settings' ? 'settings' : 'connection';
  const info = useQuery({ queryKey: ['collectors', 'connection-info'], queryFn: () => get<ConnectionInfo>('/api/v1/collectors/connection-info'), retry: false });
  const setting = useQuery({ queryKey: ['settings', 'core.collectors.settings'], queryFn: () => get<Setting>('/api/v1/settings/core.collectors.settings'), retry: false });

  let body;
  if (info.isError || setting.isError) {
    body = (
      <EmptyState
        tone="error"
        title="General settings could not be loaded"
        action={
          <Button
            onClick={() => {
              void info.refetch();
              void setting.refetch();
            }}
          >
            Try again
          </Button>
        }
      />
    );
  } else if (!info.data || !setting.data) {
    body = <PageLoader />;
  } else {
    body = section === 'connection' ? <ConnectionCard info={info.data} /> : <SettingsForm setting={setting.data} />;
  }

  return (
    <FileServerFrame tab="general">
      <SectionIntro title="General settings" text="Settings that apply to every collector in this installation, including those on file servers." />
      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(200px, 240px) 1fr', gap: 16, alignItems: 'start' }}>
        <Card title="Sections">
          <VerticalTabs
            ariaLabel="General settings sections"
            items={[
              { value: 'connection', label: 'Collector connection' },
              { value: 'settings', label: 'Collector settings' },
            ]}
            value={section}
            onChange={(v) => setParams({ section: v }, { replace: true })}
          />
        </Card>
        <div style={{ minWidth: 0 }}>{body}</div>
      </div>
    </FileServerFrame>
  );
}

function ConnectionCard({ info }: { info: ConnectionInfo }) {
  const session = useCurrentSession();
  const navigate = useNavigate();
  const toast = useToast();
  const address = info.serverAddress ?? '';
  const showLink = session.deployment.profile === 'self_hosted' && session.permissions.includes('core.settings.view');
  return (
    <SetCard title="Collector connection" description="How collectors reach Lepide. These values come from the installation and cannot be changed here.">
      <KeyValues
        items={[
          {
            label: 'Server address',
            value: (
              <span style={{ display: 'inline-flex', gap: 4, alignItems: 'center' }}>
                <code>{address}</code>
                <IconButton icon="copy" label="Copy the server address" onClick={() => void navigator.clipboard?.writeText(address).then(() => toast({ variant: 'success', message: 'Address copied' }))} />
              </span>
            ),
          },
          { label: 'Port', value: String(info.port ?? 443) },
          { label: 'Direction', value: 'Outbound from the collector' },
          { label: 'Security', value: 'HTTPS, with a certificate on both sides' },
          {
            label: 'Server certificate expires',
            value: (
              <span>
                {fmtDate(new Date(info.serverCertificateNotAfter))} {certificateExpiring(info.serverCertificateNotAfter) && <Chip tone="warn">Expiring</Chip>}
              </span>
            ),
          },
        ]}
      />
      <Banner tone="info" action={showLink ? <Button onClick={() => navigate('/settings/application-url')}>Open Application URL</Button> : undefined}>
        Collectors connect out to this address. Nothing listens on a file server, so there is no port to open on it. Allow each collector's computer to reach the address above.
      </Banner>
    </SetCard>
  );
}

function SettingsForm({ setting }: { setting: Setting }) {
  const session = useCurrentSession();
  const toast = useToast();
  const queryClient = useQueryClient();
  const readOnly = !session.permissions.includes('core.collectors.manage');
  const [limit, setLimit] = useState<number | ''>(setting.value.bufferLimitGb);
  const [autoUpdate, setAutoUpdate] = useState(setting.value.autoUpdate);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const reset = () => {
    setLimit(setting.value.bufferLimitGb);
    setAutoUpdate(setting.value.autoUpdate);
    setError(null);
  };
  useEffect(reset, [setting]);
  const dirty = limit !== setting.value.bufferLimitGb || autoUpdate !== setting.value.autoUpdate;

  async function save() {
    const message = bufferLimitError(limit);
    setError(message);
    if (message) return focusFirstError();
    setBusy(true);
    try {
      await put('/api/v1/settings/core.collectors.settings', { value: { bufferLimitGb: limit, autoUpdate }, version: setting.version });
      toast({ variant: 'success', title: 'Collector settings saved', message: 'Collectors pick the change up within a minute.' });
      await queryClient.invalidateQueries({ queryKey: ['settings', 'core.collectors.settings'] });
    } catch (e) {
      if (e instanceof ProblemError && e.problem.code === 'conflict.version') {
        toast({
          variant: 'error',
          message: 'Someone else changed this. Reload to see the latest version.',
          actions: [{ label: 'Reload', onClick: () => void queryClient.invalidateQueries({ queryKey: ['settings', 'core.collectors.settings'] }) }],
        });
      } else if (e instanceof ProblemError && e.problem.status === 422) {
        setError(e.problem.detail ?? 'Enter a whole number from 1 to 500.');
      } else {
        toast({ variant: 'error', title: 'Not saved', message: 'Something went wrong. Try again.' });
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <SetCard
      form
      title="Collector settings"
      description="These apply to every collector, not only those on file servers."
      footer={
        readOnly ? undefined : (
          <>
            <Button onClick={reset}>Cancel</Button>
            <Button variant="primary" loading={busy} disabled={!dirty} onClick={() => void save()}>
              Save changes
            </Button>
          </>
        )
      }
    >
      <LeaveGuard dirty={dirty && !readOnly} />
      <NumberField
        label="Local buffer limit"
        suffix="GB"
        min={1}
        max={500}
        value={limit}
        error={error}
        disabled={readOnly}
        help="How much a collector may keep on its own disk while it cannot reach Lepide. At the limit it stops reading events and reports what it missed."
        onChange={setLimit}
      />
      <Field help="When off, update each collector with Update agent.">
        <Checkbox label="Update collectors automatically after a server upgrade" checked={autoUpdate} disabled={readOnly} onChange={setAutoUpdate} />
      </Field>
    </SetCard>
  );
}
