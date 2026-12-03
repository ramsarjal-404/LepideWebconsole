import { Banner, Button, ConfirmDialog, EmptyState, PageLoader, SetCard, TextField, focusFirstError, useToast } from '@lepide/ds-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { useCurrentSession } from '../../../app/shell/sessionContext';
import { api, problemOf } from '../../../shared/api/client';
import { sessionKey } from '../../../shared/session/session';
import { LeaveGuard, SettingsPage } from '../../../shared/settings-layout/SettingsLayout';

/** Spaces and one trailing "/" removed, lower case (settings-application-url.md §2). */
export function cleanUrl(text: string): string {
  return text.trim().replace(/\/$/, '').toLowerCase();
}

/** The field's message, checked in the specification's order, or null when the address is valid. */
export function urlError(text: string): string | null {
  const value = cleanUrl(text);
  if (value.length === 0) {
    return 'Enter the application URL.';
  }

  if (!value.startsWith('https://')) {
    return 'The address must start with https://.';
  }

  const rest = value.slice('https://'.length);
  if (/[/?#@]/.test(rest)) {
    return 'Enter the address only, without a path, for example https://lepide.example.com.';
  }

  const match = /^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::(\d{1,5}))?$/.exec(rest);
  const host = match?.[1] ?? '';
  const port = match?.[2] === undefined ? 443 : Number(match[2]);
  const dnsOrIpv4 = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/.test(host);
  if (!match || !(dnsOrIpv4 || host.startsWith('[')) || port < 1 || port > 65535) {
    return 'Enter a valid address such as https://lepide.example.com or https://lepide.example.com:8443.';
  }

  if (value.length > 255) {
    return 'The address is too long.';
  }

  return null;
}

type Check = { title: string; message: string };

/** `/settings/application-url` (settings-application-url.md). */
export function ApplicationUrlPage() {
  const session = useCurrentSession();
  const toast = useToast();
  const queryClient = useQueryClient();
  const setting = useQuery({
    queryKey: ['settings', 'core.application_url'],
    queryFn: async () => {
      const { data } = await api.GET('/api/v1/settings/{key}', { params: { path: { key: 'core.application_url' } } });
      if (!data) {
        throw new Error('The application URL could not load.');
      }

      return data;
    },
  });
  const saved = (setting.data?.value as string | undefined) ?? '';
  const [value, setValue] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [check, setCheck] = useState<Check | null>(null);
  const button = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (setting.data) {
      setValue(saved);
    }
  }, [setting.data, saved]);

  const readOnly = session.deployment.multiTenant || !session.permissions.includes('core.settings.manage');
  const changed = cleanUrl(value) !== cleanUrl(saved);

  if (setting.isError) {
    return (
      <SettingsPage section="application-url">
        <EmptyState tone="error" title="The application URL couldn't load" message="Check your connection, then try again." action={<Button onClick={() => void setting.refetch()}>Try again</Button>} />
      </SettingsPage>
    );
  }

  if (!setting.data) {
    return (
      <SettingsPage section="application-url">
        <PageLoader />
      </SettingsPage>
    );
  }

  async function update() {
    const message = urlError(value);
    setError(message);
    if (message) {
      focusFirstError();
      return;
    }

    const url = cleanUrl(value);
    setBusy(true);
    try {
      const result = await api.POST('/api/v1/application-url/check', { body: { url } }).catch(() => null);
      const answer = result?.data;
      if (answer?.reachable && answer.certificateTrusted) {
        await save();
        return;
      }

      // A failed check counts as not reachable (§4).
      setCheck(
        answer?.reachable
          ? {
              title: "The certificate isn't trusted",
              message: `The console answered at ${url}, but its certificate is not trusted by this server. Browsers will warn users until a trusted certificate is installed.`,
            }
          : {
              title: "The console can't be reached at this address",
              message: `${url} did not answer from this server. Check the name resolves to this server and the port is open. If you save anyway, links in emails will not work until it does. The current address keeps working.`,
            },
      );
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    const url = cleanUrl(value);
    setBusy(true);
    try {
      const result = await api.PUT('/api/v1/settings/{key}', { params: { path: { key: 'core.application_url' } }, body: { value: url as never, version: setting.data!.version } });
      setCheck(null);
      if (result.data) {
        await queryClient.invalidateQueries({ queryKey: ['settings', 'core.application_url'] });
        toast({
          variant: 'success',
          title: 'Application URL updated',
          message: `New links and collector set-up commands use ${url}. The previous address still works.`,
        });
        return;
      }

      const problem = problemOf(result.error, result.response);
      if (problem.status === 422) {
        setError(problem.errors?.value?.[0] ?? problem.detail ?? null);
        focusFirstError();
      } else if (problem.code === 'forbidden.operator_only') {
        await queryClient.invalidateQueries({ queryKey: sessionKey });
      } else if (problem.code === 'conflict.version') {
        toast({
          variant: 'error',
          title: 'Application URL not updated',
          message: 'Someone else changed this. Reload to see the latest version.',
          actions: [{ label: 'Reload', onClick: () => void setting.refetch() }],
          anchor: button.current,
        });
      } else {
        toast({ variant: 'error', title: 'Application URL not updated', message: 'Something went wrong. Try again.', anchor: button.current });
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <SettingsPage section="application-url">
      <LeaveGuard dirty={changed && !readOnly} />
      {session.deployment.multiTenant && (
        <Banner tone="info">
          This installation has more than one organisation. A platform operator sets each organisation's address on the server with Lepide.Admin.
        </Banner>
      )}
      <SetCard
        form
        footer={
          readOnly ? undefined : (
            <Button ref={button} variant="primary" disabled={!changed} loading={busy} onClick={() => void update()}>
              Update URL
            </Button>
          )
        }
      >
        <TextField
          label="Application URL"
          help="The address people and collectors use to reach this console. Links in emails, notifications and exported files start with it. The previous address keeps working."
          placeholder="https://lepide.example.com"
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          value={value}
          error={error}
          disabled={readOnly}
          readOnly={busy}
          onChange={(v) => {
            setValue(v);
            setError(null);
          }}
        />
      </SetCard>
      <ConfirmDialog
        open={check !== null}
        onClose={() => setCheck(null)}
        onConfirm={() => save()}
        busy={busy}
        destructive={false}
        title={check?.title ?? ''}
        message={check?.message ?? ''}
        confirmLabel="Save anyway"
      />
    </SettingsPage>
  );
}
