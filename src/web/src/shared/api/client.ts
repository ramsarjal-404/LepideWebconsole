import createClient, { type Middleware } from 'openapi-fetch';
import type { paths } from './schema';

/**
 * The API client, generated from the committed OpenAPI document (stack §2: no hand-written request types).
 * Every unsafe request on a cookie session carries the anti-forgery token from /session (core.md §9.11).
 */
let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

const antiForgery: Middleware = {
  onRequest({ request }) {
    if (['GET', 'HEAD', 'OPTIONS'].includes(request.method)) {
      return request;
    }

    if (csrfToken) {
      request.headers.set('X-CSRF-Token', csrfToken);
    }

    // Anonymous and pre-sign-in POSTs must be JSON (core.md §9.11), including the ones that send nothing.
    if (request.body === null) {
      const headers = new Headers(request.headers);
      headers.set('Content-Type', 'application/json');
      return new Request(request, { body: '{}', headers });
    }

    return request;
  },
};

/**
 * A 401 on any request other than sign-in and the session check means the session has ended (core.md §9.9): the shell listens and
 * sends the user to the sign-in page with the "session ended" message.
 */
const unauthorizedListeners = new Set<() => void>();

export function onUnauthorized(listener: () => void): () => void {
  unauthorizedListeners.add(listener);
  return () => unauthorizedListeners.delete(listener);
}

const sessionEnded: Middleware = {
  onResponse({ request, response }) {
    const path = new URL(request.url, window.location.origin).pathname;
    if (response.status === 401 && !path.startsWith('/api/v1/auth/') && path !== '/api/v1/session') {
      unauthorizedListeners.forEach((listener) => listener());
    }

    return response;
  },
};

// fetch is looked up at call time, so tests can replace it.
export const api = createClient<paths>({ baseUrl: window.location.origin, credentials: 'same-origin', fetch: (request) => globalThis.fetch(request) });
api.use(antiForgery);
api.use(sessionEnded);

/** The fields of an `application/problem+json` answer (API §1.4) the screens use. */
export type Problem = {
  status: number;
  code?: string;
  detail?: string;
  errors?: Record<string, string[]>;
};

export const offlineMessage = "The console can't be reached. Check your connection and try again.";

/** Reads a problem from an openapi-fetch error body and its response. */
export function problemOf(error: unknown, response: Response): Problem {
  const body = (error ?? {}) as Partial<Problem>;
  return { status: response.status, code: body.code, detail: body.detail, errors: body.errors };
}

/** The message to show for a failed request: the server's detail, or a generic line. */
export function messageOf(problem: Problem): string {
  return problem.detail ?? 'Something went wrong. Try again.';
}
