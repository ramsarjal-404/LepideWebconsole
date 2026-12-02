import { Button, TextField, focusFirstError } from '@lepide/ds-react';
import { useQueryClient } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { api, messageOf, offlineMessage, problemOf } from '../../../shared/api/client';
import { sessionKey } from '../../../shared/session/session';
import { LoginStepPage } from './LoginStepPage';
import { codeMessage, isSixDigits, useStepPage } from './steps';

const recoveryMessage = 'Enter a recovery code, for example ABCDE-23456.';

/** `/login/verify` (login.md §2.6): a code from the authenticator app, or a recovery code. */
export function VerifyPage() {
  const step = useStepPage();
  const queryClient = useQueryClient();
  const [recovery, setRecovery] = useState(false);
  const [value, setValue] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const normalised = value.replace(/[\s-]/g, '');
    const valid = recovery ? /^[0-9A-Za-z]{10}$/.test(normalised) : isSixDigits(value);
    if (!valid) {
      setError(recovery ? recoveryMessage : codeMessage);
      requestAnimationFrame(() => focusFirstError());
      return;
    }

    setBusy(true);
    try {
      const result = await api.POST('/api/v1/auth/sign-in/verify', {
        body: recovery ? { code: null, recoveryCode: value.trim() } : { code: value.trim(), recoveryCode: null },
      });
      if (result.response.status === 204) {
        await queryClient.invalidateQueries({ queryKey: sessionKey });
        step.navigate(step.landing(), { replace: true });
        return;
      }

      const problem = problemOf(result.error, result.response);
      if (problem.code === 'auth.pre_auth_expired') {
        step.timedOut();
        return;
      }

      setValue('');
      setError(messageOf(problem));
      requestAnimationFrame(() => focusFirstError());
    } catch {
      setError(offlineMessage);
    } finally {
      setBusy(false);
    }
  }

  function switchMode() {
    setRecovery((r) => !r);
    setValue('');
    setError(null);
  }

  return (
    <LoginStepPage title="Enter your verification code" text="Open your authenticator app and enter the code for Lepide.">
      <form onSubmit={submit} noValidate>
        {recovery ? (
          <TextField
            label="Recovery code"
            placeholder="XXXXX-XXXXX"
            autoComplete="off"
            value={value}
            error={error}
            onChange={(v) => {
              setValue(v);
              setError(null);
            }}
            autoFocus
          />
        ) : (
          <TextField
            label="Verification code"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            value={value}
            error={error}
            onChange={(v) => {
              setValue(v);
              setError(null);
            }}
            autoFocus
          />
        )}
        <p>
          <button type="button" className="lf-link" onClick={switchMode}>
            {recovery ? 'Use your authenticator app' : 'Use a recovery code'}
          </button>
        </p>
        <Button type="submit" variant="primary" block loading={busy}>
          Verify
        </Button>
      </form>
    </LoginStepPage>
  );
}
