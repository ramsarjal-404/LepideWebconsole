import { useEffect } from 'react';
import { useNavigate, useSearchParams } from 'react-router';
import { landingAddress } from '../../../shared/session/landing';
import { useSession } from '../../../shared/session/session';

/** The common rules of the step pages (login.md §2.3): a fully signed-in visitor goes to the landing address. */
export function useStepPage() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const returnTo = params.get('returnTo');
  const session = useSession();

  useEffect(() => {
    if (session.data?.kind === 'signed_in') {
      navigate(landingAddress(returnTo), { replace: true });
    }
  }, [session.data, navigate, returnTo]);

  const query = returnTo ? `?returnTo=${encodeURIComponent(returnTo)}` : '';
  return {
    navigate,
    returnTo,
    /** Goes to another step page, keeping `returnTo`. */
    goTo: (path: string) => navigate(path + query),
    /** The pre-sign-in window has passed (or there was none): back to the form with the time-out message. */
    timedOut: () => navigate('/login?reason=timeout' + (returnTo ? `&returnTo=${encodeURIComponent(returnTo)}` : ''), { replace: true }),
    landing: () => landingAddress(returnTo),
  };
}

export const codeMessage = 'Enter the 6-digit code from your authenticator app.';

export function isSixDigits(code: string): boolean {
  return /^\d{6}$/.test(code.trim());
}
