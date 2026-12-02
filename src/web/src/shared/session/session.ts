import { useQuery } from '@tanstack/react-query';
import { api, setCsrfToken } from '../api/client';
import type { components } from '../api/schema';

export type Session = components['schemas']['SessionResponse'];

/** What GET /session says about the visitor (core.md §9.9; login.md §2.1). */
export type SessionState =
  | { kind: 'signed_in'; session: Session }
  | { kind: 'signed_out' }
  | { kind: 'no_tenant' };

export const sessionKey = ['session'] as const;

/** Set when the user signs out on purpose, so the shell does not report it as an ended session (core.md §9.9). */
let signedOutByUser = false;

export function markSignedOutByUser(): void {
  signedOutByUser = true;
}

/** True once after a deliberate sign-out. */
export function takeSignedOutByUser(): boolean {
  const value = signedOutByUser;
  signedOutByUser = false;
  return value;
}

export async function fetchSession(background = false): Promise<SessionState> {
  const { data, error, response } = await api.GET('/api/v1/session', {
    headers: background ? { 'X-Lepide-Background': '1' } : undefined,
  });
  if (data) {
    setCsrfToken(data.csrfToken ?? null);
    return { kind: 'signed_in', session: data };
  }

  setCsrfToken(null);
  if (response.status === 401) {
    return { kind: 'signed_out' };
  }

  if (response.status === 404 && (error as { code?: string } | undefined)?.code === 'not_found.tenant') {
    return { kind: 'no_tenant' };
  }

  throw new Error(`GET /session answered ${response.status}`);
}

/**
 * The session, loaded once. The shell refreshes it every 5 minutes as a background request (which does not count as activity,
 * core.md §9.2) and after any 403 for a permission or the licence.
 */
export function useSession() {
  return useQuery({ queryKey: sessionKey, queryFn: () => fetchSession(false), refetchOnWindowFocus: false, retry: false, staleTime: Infinity });
}

export function hasPermission(session: Session, key: string): boolean {
  return session.permissions.includes(key);
}
