import { SignIn, type SignInValues } from '@lepide/ds-react';
import { useEffect } from 'react';
import { useNavigate, useSearchParams } from 'react-router';
import { api, messageOf, offlineMessage, problemOf } from '../../../shared/api/client';
import { landingAddress } from '../../../shared/session/landing';
import { useSession } from '../../../shared/session/session';
import { SLIDES, STEP_PATH } from './slides';

const REASONS: Record<string, string> = {
  expired: 'Your session has ended. Sign in again.',
  timeout: 'Your sign-in timed out. Enter your email and password again.',
  restored: 'The restore finished. Sign in again.',
  no_access: 'Your account has no access to this console. Contact an administrator.',
};

export const noTenantMessage = 'This address is not linked to an organisation. Check the address or contact your administrator.';

/** `/login` (login.md §2.1, §2.2): the design system's SignIn, unchanged, and nothing else. */
export function LoginPage() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const session = useSession();
  const returnTo = params.get('returnTo');

  useEffect(() => {
    if (session.data?.kind === 'signed_in') {
      navigate(landingAddress(returnTo), { replace: true });
    }
  }, [session.data, navigate, returnTo]);

  const reason = params.get('reason');
  const subtitle = session.data?.kind === 'no_tenant' ? noTenantMessage : reason ? REASONS[reason] : undefined;

  async function signIn({ email, password }: SignInValues): Promise<void> {
    let result;
    try {
      result = await api.POST('/api/v1/auth/sign-in', { body: { email, password } });
    } catch {
      throw new Error(offlineMessage);
    }

    const next = result.data ? STEP_PATH[result.data.next] : undefined;
    if (next) {
      // A correct password is not yet a sign-in: go to the next step at once and leave the promise pending, so SignIn never shows
      // "Signed in" (login.md §1, §2.2).
      const query = returnTo ? `?returnTo=${encodeURIComponent(returnTo)}` : '';
      navigate(next + query);
      return new Promise<void>(() => {});
    }

    throw new Error(messageOf(problemOf(result.error, result.response)));
  }

  return <SignIn onSubmit={signIn} forgotPasswordTo="/login/help" slides={SLIDES} showKeepSignedIn={false} subtitle={subtitle} />;
}
