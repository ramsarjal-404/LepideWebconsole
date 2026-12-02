import { Button, Checkbox, EmptyState, IconButton, Steps, TextField, focusFirstError, useToast } from '@lepide/ds-react';
import { useQueryClient } from '@tanstack/react-query';
import QRCode from 'qrcode';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { api, messageOf, offlineMessage, problemOf } from '../../../shared/api/client';
import { sessionKey } from '../../../shared/session/session';
import { LoginStepPage } from './LoginStepPage';
import { codeMessage, isSixDigits, useStepPage } from './steps';

type Enrolment = { secret: string; otpauthUri: string; qrSvg: string | null };

/** The setup key grouped in fours, as login.md §2.5 shows it. */
export function groupKey(secret: string): string {
  return secret.replace(/(.{4})/g, '$1 ').trim();
}

/** The text of the downloaded recovery codes: headed by the login and the date, one code per line (login.md §2.5). */
export function recoveryCodesFile(login: string, date: Date, codes: readonly string[]): string {
  return [`Lepide recovery codes for ${login}`, `Created ${date.toISOString().slice(0, 10)}`, '', ...codes, ''].join('\n');
}

/** The login inside an otpauth address (`otpauth://totp/Lepide:<login>?…`). */
export function loginOf(otpauthUri: string): string {
  const label = decodeURIComponent(otpauthUri.replace(/^otpauth:\/\/totp\//, '').split('?')[0] ?? '');
  return label.includes(':') ? label.slice(label.indexOf(':') + 1) : label;
}

/** `/login/enrol` (login.md §2.5): Scan, Verify, Recovery codes. */
export function EnrolPage() {
  const step = useStepPage();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [current, setCurrent] = useState(0);
  const [enrolment, setEnrolment] = useState<Enrolment | null>(null);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [code, setCode] = useState('');
  const [codeError, setCodeError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [codes, setCodes] = useState<string[]>([]);
  const [saved, setSaved] = useState(false);
  const started = useRef(-1);
  const continueButton = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    // Ask once per attempt (React may run effects twice in development); the server answers a repeat with the same secret.
    if (started.current === attempt) {
      return;
    }

    started.current = attempt;
    setFailed(false);
    void (async () => {
      try {
        const result = await api.POST('/api/v1/auth/mfa/enrol');
        if (result.data) {
          const qrSvg = await QRCode.toString(result.data.otpauthUri, { type: 'svg', margin: 1, width: 200 }).catch(() => null);
          setEnrolment({ ...result.data, qrSvg });
          return;
        }

        if (problemOf(result.error, result.response).code === 'auth.pre_auth_expired') {
          step.timedOut();
          return;
        }

        setFailed(true);
      } catch {
        setFailed(true);
      }
    })();
  }, [attempt, step]);

  async function verify(event: FormEvent) {
    event.preventDefault();
    if (!isSixDigits(code)) {
      setCodeError(codeMessage);
      requestAnimationFrame(() => focusFirstError());
      return;
    }

    setBusy(true);
    try {
      const result = await api.POST('/api/v1/auth/mfa/enrol/confirm', { body: { code: code.trim(), recoveryCode: null } });
      if (result.data) {
        setCodes([...result.data.recoveryCodes]);
        setCurrent(2);
        return;
      }

      const problem = problemOf(result.error, result.response);
      if (problem.code === 'auth.pre_auth_expired') {
        step.timedOut();
        return;
      }

      setCode('');
      setCodeError(messageOf(problem));
      requestAnimationFrame(() => focusFirstError());
    } catch {
      setCodeError(offlineMessage);
    } finally {
      setBusy(false);
    }
  }

  async function copy(text: string, title: string) {
    await navigator.clipboard?.writeText(text);
    toast({ variant: 'success', title, message: 'Paste it somewhere safe.' });
  }

  function download() {
    const blob = new Blob([recoveryCodesFile(enrolment ? loginOf(enrolment.otpauthUri) : '', new Date(), codes)], { type: 'text/plain' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'lepide-recovery-codes.txt';
    link.click();
    URL.revokeObjectURL(link.href);
  }

  async function finish() {
    if (!saved) {
      toast({ variant: 'error', title: 'Recovery codes not saved', message: 'Save your recovery codes and tick the box to continue.', anchor: continueButton.current });
      return;
    }

    await queryClient.invalidateQueries({ queryKey: sessionKey });
    step.navigate(step.landing(), { replace: true });
  }

  if (failed) {
    return (
      <LoginStepPage title="Set up two-factor authentication">
        <EmptyState tone="error" title="Set-up couldn't start" action={<Button onClick={() => setAttempt((a) => a + 1)}>Try again</Button>} />
      </LoginStepPage>
    );
  }

  return (
    <LoginStepPage title="Set up two-factor authentication" backLink={current < 2}>
      <Steps steps={['Scan', 'Verify', 'Recovery codes']} current={current} />
      {current === 0 && (
        <div className="stack">
          <p>Scan this code with an authenticator app, such as Microsoft Authenticator or Google Authenticator.</p>
          {enrolment?.qrSvg && (
            // The SVG comes from the qrcode package, built from the server's otpauth address; it holds no markup of the user's.
            <div role="img" aria-label="QR code for your authenticator app" dangerouslySetInnerHTML={{ __html: enrolment.qrSvg }} />
          )}
          <p>Or enter this setup key</p>
          <div className="row">
            <code>{enrolment ? groupKey(enrolment.secret) : '…'}</code>
            <IconButton icon="copy" label="Copy setup key" disabled={!enrolment} onClick={() => enrolment && void copy(enrolment.secret, 'Setup key copied')} />
          </div>
          <Button variant="primary" block disabled={!enrolment} onClick={() => setCurrent(1)}>
            Next
          </Button>
        </div>
      )}
      {current === 1 && (
        <form onSubmit={verify} noValidate>
          <TextField
            label="Verification code"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            value={code}
            error={codeError}
            onChange={(v) => {
              setCode(v);
              setCodeError(null);
            }}
            autoFocus
          />
          <div className="row row--end">
            <Button type="button" onClick={() => setCurrent(0)}>
              Back
            </Button>
            <Button type="submit" variant="primary" loading={busy}>
              Next
            </Button>
          </div>
        </form>
      )}
      {current === 2 && (
        <div className="stack">
          <p>Save these recovery codes somewhere safe. Each one signs you in once if you lose your authenticator app. They are not shown again.</p>
          <div className="grid2" aria-label="Recovery codes">
            {codes.map((c) => (
              <code key={c}>{c}</code>
            ))}
          </div>
          <div className="row">
            <Button icon="copy" onClick={() => void copy(codes.join('\n'), 'Recovery codes copied')}>
              Copy codes
            </Button>
            <Button icon="download" onClick={download}>
              Download codes
            </Button>
          </div>
          <Checkbox checked={saved} onChange={setSaved} label="I have saved my recovery codes" />
          <Button ref={continueButton} variant="primary" block onClick={() => void finish()}>
            Continue to the console
          </Button>
        </div>
      )}
    </LoginStepPage>
  );
}
