import { Button, Modal, PasswordField, TextField, focusFirstError, useToast } from '@lepide/ds-react';
import { useState } from 'react';
import { recoveryCodesFile } from '../../modules/core/login/EnrolPage';
import { api, messageOf, problemOf } from '../../shared/api/client';

/** The checks made before Change password is sent (core.md §9.9); the server applies the password policy. */
export function changePasswordErrors(current: string, next: string, confirm: string): { currentPassword?: string; newPassword?: string; confirm?: string } {
  const found: { currentPassword?: string; newPassword?: string; confirm?: string } = {};
  if (!current) found.currentPassword = 'Enter your current password.';
  if (!next) found.newPassword = 'Enter a new password.';
  else if (next !== confirm) found.confirm = 'The passwords do not match.';
  return found;
}

/** Account menu › Change password (local users): POST /auth/password. The user's other sessions end; this one stays. */
export function ChangePasswordDialog({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [errors, setErrors] = useState<ReturnType<typeof changePasswordErrors>>({});
  const [busy, setBusy] = useState(false);

  async function submit() {
    const found = changePasswordErrors(current, next, confirm);
    setErrors(found);
    if (Object.keys(found).length) {
      focusFirstError();
      return;
    }

    setBusy(true);
    try {
      const r = await api.POST('/api/v1/auth/password', { body: { currentPassword: current, newPassword: next } });
      if (r.response.ok) {
        toast({ variant: 'success', title: 'Password changed', message: 'You are signed out everywhere else.' });
        onClose();
        return;
      }

      const problem = problemOf(r.error, r.response);
      if (problem.errors) {
        setErrors({ currentPassword: problem.errors.currentPassword?.[0], newPassword: problem.errors.newPassword?.[0] });
        focusFirstError();
      } else {
        toast({ variant: 'error', title: 'Not saved', message: messageOf(problem) });
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onClose={onClose}
      size="sm"
      icon="lock"
      title="Change password"
      onSubmit={() => void submit()}
      footer={
        <>
          <Button type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" loading={busy}>
            Change password
          </Button>
        </>
      }
    >
      <PasswordField label="Current password" autoComplete="current-password" value={current} error={errors.currentPassword} onChange={(v) => (setCurrent(v), setErrors((e) => ({ ...e, currentPassword: undefined })))} />
      <PasswordField label="New password" autoComplete="new-password" value={next} error={errors.newPassword} onChange={(v) => (setNext(v), setErrors((e) => ({ ...e, newPassword: undefined })))} />
      <PasswordField label="Confirm new password" autoComplete="new-password" value={confirm} error={errors.confirm} onChange={(v) => (setConfirm(v), setErrors((e) => ({ ...e, confirm: undefined })))} />
    </Modal>
  );
}

/** Account menu › Recovery codes: a current code, then ten new codes shown once (POST /auth/mfa/recovery-codes). The old codes stop working. */
export function RecoveryCodesDialog({ login, onClose }: { login: string; onClose: () => void }) {
  const toast = useToast();
  const [code, setCode] = useState('');
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);

  async function submit() {
    if (codes) {
      onClose();
      return;
    }

    if (!/^\d{6}$/.test(code.trim())) {
      setError('Enter the 6-digit code from your authenticator app.');
      focusFirstError();
      return;
    }

    setBusy(true);
    try {
      const r = await api.POST('/api/v1/auth/mfa/recovery-codes', { body: { code: code.trim(), recoveryCode: null } });
      if (r.data) {
        setCodes(r.data.recoveryCodes);
        return;
      }

      const problem = problemOf(r.error, r.response);
      setError(problem.status === 401 ? "That code isn't right. Enter the current code from your authenticator app." : messageOf(problem));
      focusFirstError();
    } finally {
      setBusy(false);
    }
  }

  function download() {
    const blob = new Blob([recoveryCodesFile(login, new Date(), codes ?? [])], { type: 'text/plain' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'lepide-recovery-codes.txt';
    link.click();
    URL.revokeObjectURL(link.href);
  }

  return (
    <Modal
      open
      onClose={onClose}
      size="sm"
      icon="key"
      title="Recovery codes"
      onSubmit={() => void submit()}
      footer={
        codes ? (
          <Button type="submit" variant="primary">
            Close
          </Button>
        ) : (
          <>
            <Button type="button" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={busy}>
              Create new codes
            </Button>
          </>
        )
      }
    >
      {codes ? (
        <>
          <p>Save these recovery codes somewhere safe. Each one signs you in once if you lose your authenticator app. They are not shown again. Your earlier codes no longer work.</p>
          <div className="grid2" aria-label="Recovery codes">
            {codes.map((c) => (
              <code key={c}>{c}</code>
            ))}
          </div>
          <div className="row">
            <Button
              type="button"
              icon="copy"
              onClick={() => {
                void navigator.clipboard?.writeText(codes.join('\n'));
                toast({ variant: 'success', message: 'Recovery codes copied' });
              }}
            >
              Copy codes
            </Button>
            <Button type="button" icon="download" onClick={download}>
              Download codes
            </Button>
          </div>
        </>
      ) : (
        <>
          <p>New codes replace your current ones. Enter the code from your authenticator app to continue.</p>
          <TextField label="Verification code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code} error={error} onChange={(v) => (setCode(v), setError(undefined))} />
        </>
      )}
    </Modal>
  );
}
