/**
 * The landing address after sign-in (login.md §2.7): `returnTo` when it is a path on this site that starts with one `/`, does not start
 * with `//` and is not a sign-in page; otherwise Home. Never an absolute address.
 */
export function landingAddress(returnTo: string | null | undefined): string {
  if (!returnTo || !returnTo.startsWith('/') || returnTo.startsWith('//') || returnTo.startsWith('/\\')) {
    return '/';
  }

  if (returnTo === '/login' || returnTo.startsWith('/login/') || returnTo.startsWith('/login?')) {
    return '/';
  }

  return returnTo;
}

/** The address of the sign-in page that returns to `path` afterwards, with an optional reason (login.md §2.1). */
export function signInAddress(path: string, reason?: 'expired' | 'timeout' | 'restored'): string {
  const query = new URLSearchParams();
  if (path && path !== '/') {
    query.set('returnTo', path);
  }

  if (reason) {
    query.set('reason', reason);
  }

  const text = query.toString();
  return text ? `/login?${text}` : '/login';
}
