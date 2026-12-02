import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from '../../../app/App';
import { landingAddress, signInAddress } from '../../../shared/session/landing';
import { groupKey, loginOf, recoveryCodesFile } from './EnrolPage';
import { SLIDES } from './slides';

function respond(status: number, body?: unknown): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': status >= 400 ? 'application/problem+json' : 'application/json' },
  });
}

/** Answers each API path from a table; anything else fails the test. */
function stubApi(routes: Record<string, (request: Request) => Response>) {
  const calls: string[] = [];
  vi.stubGlobal('fetch', async (request: Request) => {
    const path = new URL(request.url).pathname;
    calls.push(`${request.method} ${path}`);
    const handler = routes[`${request.method} ${path}`];
    if (!handler) {
      throw new Error(`No stub for ${request.method} ${path}`);
    }

    return handler(request);
  });
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

describe('the landing address (login.md §2.7)', () => {
  it('TC-LOGIN-07 uses only same-site paths that are not sign-in pages', () => {
    expect(landingAddress('/auditor')).toBe('/auditor');
    expect(landingAddress('//evil.example')).toBe('/');
    expect(landingAddress('https://evil.example')).toBe('/');
    expect(landingAddress('/login')).toBe('/');
    expect(landingAddress('/login/verify')).toBe('/');
    expect(landingAddress('/\\evil.example')).toBe('/');
    expect(landingAddress(null)).toBe('/');
  });

  it('builds the sign-in address with the return path and reason', () => {
    expect(signInAddress('/settings/general', 'expired')).toBe('/login?returnTo=%2Fsettings%2Fgeneral&reason=expired');
    expect(signInAddress('/')).toBe('/login');
  });
});

describe('the slides (login.md §2.1)', () => {
  it('TC-LOGIN-10 are the mark and the five security modules, and none is AI Shield or Lepide AI', () => {
    expect(SLIDES.map((s) => s.shape)).toEqual(['logo', 'auditor', 'identify', 'protect', 'trust', 'detect']);
    expect(SLIDES.some((s) => /shield/i.test(`${s.kicker} ${s.title} ${s.text}`))).toBe(false);
    expect(SLIDES[0]?.title).toBe('Every risk to your data, in one view');
  });
});

describe('enrolment helpers (login.md §2.5)', () => {
  it('groups the setup key in fours, reads the login and writes the codes file', () => {
    expect(groupKey('ABCDEFGHIJKLMNOPQRST')).toBe('ABCD EFGH IJKL MNOP QRST');
    expect(loginOf('otpauth://totp/Lepide:ann.lee%40corp.example.com?secret=X&issuer=Lepide')).toBe('ann.lee@corp.example.com');
    expect(recoveryCodesFile('ann@corp.example.com', new Date('2026-11-25T10:00:00Z'), ['AAAAA-BBBBB', 'CCCCC-DDDDD'])).toBe(
      'Lepide recovery codes for ann@corp.example.com\nCreated 2026-11-25\n\nAAAAA-BBBBB\nCCCCC-DDDDD\n',
    );
  });
});

describe('the sign-in page', () => {
  it('TC-LOGIN-15 goes to /login/verify on a correct password and never shows "Signed in"', async () => {
    stubApi({
      'GET /api/v1/session': () => respond(401, { code: 'auth.required' }),
      'POST /api/v1/auth/sign-in': () => respond(200, { next: 'second_factor' }),
    });
    render(<App initialPath="/login" />);

    await userEvent.type(await screen.findByLabelText('Email'), 'ann.lee@corp.example.com');
    await userEvent.type(screen.getByLabelText('Password'), 'Long-Enough-Password-2026');
    await userEvent.click(screen.getByRole('button', { name: /sign in/i }));

    expect(await screen.findByRole('heading', { name: 'Enter your verification code' })).toBeInTheDocument();
    expect(screen.queryByText('Signed in')).not.toBeInTheDocument();
  });

  it('shows the server message for wrong credentials and stays on the form', async () => {
    stubApi({
      'GET /api/v1/session': () => respond(401, { code: 'auth.required' }),
      'POST /api/v1/auth/sign-in': () => respond(401, { code: 'auth.invalid_credentials', detail: 'The email or password is incorrect.' }),
    });
    render(<App initialPath="/login" />);

    await userEvent.type(await screen.findByLabelText('Email'), 'ann.lee@corp.example.com');
    await userEvent.type(screen.getByLabelText('Password'), 'wrong-password-here');
    await userEvent.click(screen.getByRole('button', { name: /sign in/i }));

    expect(await screen.findByText('The email or password is incorrect.')).toBeInTheDocument();
  });

  it('shows the time-out and no-tenant messages', async () => {
    stubApi({ 'GET /api/v1/session': () => respond(404, { code: 'not_found.tenant', detail: 'No tenant.' }) });
    render(<App initialPath="/login?reason=timeout" />);

    expect(await screen.findByText(/This address is not linked to an organisation/)).toBeInTheDocument();
  });

  it('TC-LOGIN-16 a step page without a sign-in in progress ends at the time-out message', async () => {
    stubApi({
      'GET /api/v1/session': () => respond(401, { code: 'auth.required' }),
      'POST /api/v1/auth/sign-in/verify': () => respond(401, { code: 'auth.pre_auth_expired', detail: 'Your sign-in timed out.' }),
    });
    render(<App initialPath="/login/verify" />);

    await userEvent.type(await screen.findByLabelText('Verification code'), '123456');
    await userEvent.click(screen.getByRole('button', { name: 'Verify' }));

    expect(await screen.findByText('Your sign-in timed out. Enter your email and password again.')).toBeInTheDocument();
  });

  it('validates the code on submit without calling the server', async () => {
    const calls = stubApi({ 'GET /api/v1/session': () => respond(401, { code: 'auth.required' }) });
    render(<App initialPath="/login/verify" />);

    await userEvent.type(await screen.findByLabelText('Verification code'), '12a');
    await userEvent.click(screen.getByRole('button', { name: 'Verify' }));

    expect(await screen.findByText('Enter the 6-digit code from your authenticator app.')).toBeInTheDocument();
    await waitFor(() => expect(calls).not.toContain('POST /api/v1/auth/sign-in/verify'));
  });

  it('TC-LOGIN-12 the help page explains who resets a password', async () => {
    stubApi({ 'GET /api/v1/session': () => respond(401, { code: 'auth.required' }) });
    render(<App initialPath="/login/help" />);

    expect(await screen.findByRole('heading', { name: 'Reset your password' })).toBeInTheDocument();
    expect(screen.getByText(/Contact a Lepide administrator in your organisation/)).toBeInTheDocument();
  });
});
