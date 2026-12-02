import { createContext, useContext } from 'react';
import type { Session } from '../../shared/session/session';

export const SessionContext = createContext<Session | null>(null);

/** The signed-in session inside the shell (pages under the shell always have one). */
export function useCurrentSession(): Session {
  const session = useContext(SessionContext);
  if (!session) {
    throw new Error('useCurrentSession is used outside the console shell.');
  }

  return session;
}
