import { Button, PasswordField, focusFirstError } from '@lepide/ds-react';
import { useState, type FormEvent } from 'react';
import { api, messageOf, offlineMessage, problemOf } from '../../../shared/api/client';
import { LoginStepPage } from './LoginStepPage';
import { STEP_PATH } from './slides';
import { useStepPage } from './steps';

/** `/login/password` (login.md §2.4): a user with a temporary password chooses their own. */
export function PasswordPage() {
  const step = useStepPage();
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [errors, setErrors] = useState<{ password?: string; confirm?: string }>({});
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const found: typeof errors = {};
    if (password.length === 0) {
      found.password = 'Enter a new password.';
    }

    if (confirm !== password) {
      found.confirm = 'The passwords do not match.';
    }

    setErrors(found);
    if (found.password || found.confirm) {
      requestAnimationFrame(() => focusFirstError());
      return;
    }

    setBusy(true);
    try {
      const result = await api.POST('/api/v1/auth/sign-in/password', { body: { newPassword: password } });
      const next = result.data ? STEP_PATH[result.data.next] : undefined;
      if (next) {
        step.goTo(next);
        return;
      }

      const problem = problemOf(result.error, result.response);
      if (problem.code === 'auth.pre_auth_expired') {
        step.timedOut();
        return;
      }

      setErrors({ password: problem.errors?.newPassword?.[0] ?? messageOf(problem) });
      requestAnimationFrame(() => focusFirstError());
    } catch {
      setErrors({ password: offlineMessage });
    } finally {
      setBusy(false);
    }
  }

  return (
    <LoginStepPage title="Change your password" text="Your password was set by an administrator. Choose your own to continue.">
      <form onSubmit={submit} noValidate>
        <PasswordField
          label="New password"
          autoComplete="new-password"
          maxLength={128}
          help="At least 12 characters."
          value={password}
          error={errors.password}
          onChange={(v) => {
            setPassword(v);
            setErrors((e) => ({ ...e, password: undefined }));
          }}
        />
        <PasswordField
          label="Confirm new password"
          autoComplete="new-password"
          maxLength={128}
          value={confirm}
          error={errors.confirm}
          onChange={(v) => {
            setConfirm(v);
            setErrors((e) => ({ ...e, confirm: undefined }));
          }}
        />
        <Button type="submit" variant="primary" block loading={busy}>
          Change password
        </Button>
      </form>
    </LoginStepPage>
  );
}
