import { expect, test, type Page } from '@playwright/test';
import { adminEmail, adminPassword } from './setup';
import { expectAccessible, freshCode, saveAdminSecret, signIn } from './helpers';

/**
 * login.md §6 and home.md §6 (M1 cases), through the real pages against a real server. One story, in order: the built-in
 * administrator's first sign-in enrols a second factor; later sign-ins use a code or a recovery code; a new local user replaces a
 * temporary password and enrols.
 */
test.describe.configure({ mode: 'serial' });

let secret = '';
let recoveryCodes: string[] = [];

async function signOut(page: Page) {
  await page.locator('.lf-dock__account').click();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page).toHaveURL(/\/login$/);
}

async function enrol(page: Page): Promise<{ secret: string; codes: string[] }> {
  await expect(page).toHaveURL(/\/login\/enrol/);
  await expect(page.getByRole('heading', { name: 'Set up two-factor authentication' })).toBeVisible();
  await expect(page.getByRole('img', { name: 'QR code for your authenticator app' })).toBeVisible();
  await expectAccessible(page, 'enrol, step 1');
  const key = (await page.locator('code').first().innerText()).replace(/\s/g, '');
  await page.getByRole('button', { name: 'Next' }).click();
  await expectAccessible(page, 'enrol, step 2');
  await page.getByLabel('Verification code').fill(await freshCode(key));
  await page.getByRole('button', { name: 'Next' }).click();
  const codes = page.getByLabel('Recovery codes').locator('code');
  await expect(codes).toHaveCount(10);
  await expectAccessible(page, 'enrol, step 3');
  return { secret: key, codes: await codes.allInnerTexts() };
}

test('TC-LOGIN-05 a wrong password shows the generic message and stays on the form', async ({ page }) => {
  await page.goto('/login');
  await expectAccessible(page, '/login');
  await page.getByLabel('Email').fill(adminEmail);
  await page.getByLabel('Password', { exact: true }).fill('Not-The-Password-2026');
  await page.getByRole('button', { name: /sign in/i }).click();

  await expect(page.getByText('The email or password is incorrect.')).toBeVisible();
  await expect(page).toHaveURL(/\/login$/);
});

test('TC-LOGIN-12 "Forgot password?" explains who resets a password', async ({ page }) => {
  await page.goto('/login');
  await page.getByRole('link', { name: 'Forgot password?' }).click();

  await expect(page).toHaveURL(/\/login\/help/);
  await expect(page.getByText(/Contact a Lepide administrator in your organisation/)).toBeVisible();
  await expectAccessible(page, '/login/help');
  await page.getByRole('button', { name: 'Back to sign in' }).click();
  await expect(page).toHaveURL(/\/login$/);
});

test('first sign-in enrols a second factor; TC-LOGIN-03 Continue needs the box ticked; Home shows the built module', async ({ page }) => {
  await page.goto('/login');
  await page.getByLabel('Email').fill(adminEmail);
  await page.getByLabel('Password', { exact: true }).fill(adminPassword);
  await page.getByRole('button', { name: /sign in/i }).click();

  const enrolled = await enrol(page);
  secret = enrolled.secret;
  recoveryCodes = enrolled.codes;
  saveAdminSecret(secret);

  await page.getByRole('button', { name: 'Continue to the console' }).click();
  await expect(page.getByText('Save your recovery codes and tick the box to continue.')).toBeVisible();
  await expect(page).toHaveURL(/\/login\/enrol/);

  await page.getByText('I have saved my recovery codes').click();
  await page.getByRole('button', { name: 'Continue to the console' }).click();

  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole('heading', { name: /^Good (morning|afternoon|evening), / })).toBeVisible();
  await expect(page.getByText('Open a module below.')).toBeVisible();
  await expect(page.getByText('No modules are available')).toHaveCount(0);
  await expect(page.getByText('Track user interactions to sensitive data and key infrastructure.')).toBeVisible();
  await expect(page.getByText('AI Shield')).toHaveCount(0);
  await expectAccessible(page, 'Home');
});

test('TC-LOGIN-01 sign-in with a password and a current code lands on Home and is audited', async ({ page }) => {
  await signIn(page, adminEmail, adminPassword, secret);

  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByText('Signed in')).toHaveCount(0);
  const now = new Date();
  const from = new Date(now.getTime() - 3_600_000).toISOString();
  const to = new Date(now.getTime() + 3_600_000).toISOString();
  const log = await page.request.get(`/api/v1/audit-log?filter[occurredAt][gte]=${encodeURIComponent(from)}&filter[occurredAt][lte]=${encodeURIComponent(to)}&filter[action][in]=core.user.signed_in`);
  expect(log.ok()).toBe(true);
  expect((await log.json()).total).toBeGreaterThanOrEqual(2);
  await signOut(page);
});

test('TC-LOGIN-11 sign-in and the verification page work from the keyboard alone', async ({ page }) => {
  await page.goto('/login');
  await page.getByLabel('Email').focus();
  await page.keyboard.type(adminEmail);
  // SignIn's order, as the prototype: Email, "Forgot password?" (on the password label row), Password.
  await page.keyboard.press('Tab');
  await expect(page.getByRole('link', { name: 'Forgot password?' })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByLabel('Password', { exact: true })).toBeFocused();
  await page.keyboard.type(adminPassword);
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/login\/verify/);
  await expect(page.getByLabel('Verification code')).toBeFocused();
  await expectAccessible(page, '/login/verify');
  await page.keyboard.type(await freshCode(secret));
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/$/);
  await signOut(page);
});

test('TC-LOGIN-08 a signed-out visitor to a page lands there after signing in', async ({ page }) => {
  await page.goto('/settings/general');
  await expect(page).toHaveURL(/\/login\?returnTo=%2Fsettings%2Fgeneral/);
  await page.getByLabel('Email').fill(adminEmail);
  await page.getByLabel('Password', { exact: true }).fill(adminPassword);
  await page.getByRole('button', { name: /sign in/i }).click();
  await page.getByLabel('Verification code').fill(await freshCode(secret));
  await page.getByRole('button', { name: 'Verify' }).click();

  await expect(page).toHaveURL(/\/settings\/general$/);
  await signOut(page);
});

test('TC-LOGIN-04 a recovery code signs in once', async ({ page }) => {
  for (const attempt of [1, 2]) {
    await page.goto('/login');
    await page.getByLabel('Email').fill(adminEmail);
    await page.getByLabel('Password', { exact: true }).fill(adminPassword);
    await page.getByRole('button', { name: /sign in/i }).click();
    await page.getByRole('button', { name: 'Use a recovery code' }).click();
    await page.getByLabel('Recovery code').fill(recoveryCodes[0]!);
    await page.getByRole('button', { name: 'Verify' }).click();
    if (attempt === 1) {
      await expect(page).toHaveURL(/\/$/);
      await signOut(page);
    } else {
      await expect(page.getByText('That recovery code is not valid or has already been used.')).toBeVisible();
    }
  }
});

test('TC-LOGIN-02 a new local user replaces the temporary password, enrols and lands on Home', async ({ page, browser }) => {
  await signIn(page, adminEmail, adminPassword, secret);
  await expect(page).toHaveURL(/\/$/);
  const session = await (await page.request.get('/api/v1/session')).json();
  const roles = await (await page.request.get('/api/v1/roles?limit=1000')).json();
  const analyst = roles.items.find((r: { name: string }) => r.name === 'Analyst');
  const email = `nina.${Date.now()}@corp.example.com`;
  const created = await page.request.post('/api/v1/users', {
    headers: { 'X-CSRF-Token': session.csrfToken },
    data: { displayName: 'Nina New', email, roleId: analyst.id, scope: null, signInMethod: 'password' },
  });
  expect(created.status()).toBe(201);
  const temporary = (await created.json()).temporaryPassword as string;

  const context = await browser.newContext();
  const newcomer = await context.newPage();
  await newcomer.goto('/login');
  await newcomer.getByLabel('Email').fill(email);
  await newcomer.getByLabel('Password', { exact: true }).fill(temporary);
  await newcomer.getByRole('button', { name: /sign in/i }).click();

  await expect(newcomer).toHaveURL(/\/login\/password/);
  await expectAccessible(newcomer, '/login/password');
  await newcomer.getByLabel('New password', { exact: true }).fill('Nina-Own-Password-2026');
  await newcomer.getByLabel('Confirm new password').fill('Nina-Own-Password-2026');
  await newcomer.getByRole('button', { name: 'Change password' }).click();

  await enrol(newcomer);
  await newcomer.getByText('I have saved my recovery codes').click();
  await newcomer.getByRole('button', { name: 'Continue to the console' }).click();
  await expect(newcomer).toHaveURL(/\/$/);
  await expect(newcomer.getByRole('heading', { name: /, Nina$/ })).toBeVisible();
  await context.close();
});
