import { expect, test, type Page } from '@playwright/test';
import { adminEmail, adminPassword } from './setup';
import { expectAccessible, freshCode, signIn, signInAdmin } from './helpers';

/**
 * The M1 exit test (build order, M1): a new user enrols a second factor and signs in; role differences are visible; the audit chain
 * verifies. The new user is an Auditor, who sees every settings page read-only: the difference from the administrator shows on the page and in
 * the API.
 */
test.describe.configure({ mode: 'serial' });

const email = `ines.${Date.now()}@corp.example.com`;
const password = 'Ines-Own-Password-2026';
let secret = '';
let admin: Page;
let user: Page;

test.beforeAll(async ({ browser }) => {
  admin = await (await browser.newContext({ extraHTTPHeaders: { 'X-Test-Remote-Address': '198.51.100.60' } })).newPage();
  await signInAdmin(admin, adminEmail, adminPassword);
});

test.afterAll(async () => {
  await admin.context().close();
  await user?.context().close();
});

test('M1 exit: a new user enrols a second factor and signs in', async ({ browser }) => {
  // The administrator adds the user in Role management.
  await admin.goto('/settings/role-management');
  await admin.getByRole('button', { name: 'Add members' }).click();
  const dialog = admin.getByRole('dialog', { name: 'Add local user' });
  await dialog.getByLabel('Full name').fill('Ines Iqbal');
  await dialog.getByLabel('Email').fill(email);
  await dialog.getByRole('combobox', { name: 'Role' }).click();
  await admin.getByRole('option', { name: 'Auditor' }).click();
  await dialog.getByRole('button', { name: 'Add user' }).click();
  const shown = admin.getByRole('dialog', { name: 'Temporary password' });
  await expect(shown.locator('code')).toHaveText(/\S{12,}/);
  const temporary = (await shown.locator('code').innerText()).trim();
  await shown.getByRole('button', { name: 'Close' }).last().click();

  // The user replaces the temporary password, enrols an authenticator and reaches Home.
  user = await (await browser.newContext({ extraHTTPHeaders: { 'X-Test-Remote-Address': '198.51.100.61' } })).newPage();
  await user.goto('/login');
  await user.getByLabel('Email').fill(email);
  await user.getByLabel('Password', { exact: true }).fill(temporary);
  await user.getByRole('button', { name: /sign in/i }).click();
  await user.getByLabel('New password', { exact: true }).fill(password);
  await user.getByLabel('Confirm new password').fill(password);
  await user.getByRole('button', { name: 'Change password' }).click();
  await expect(user).toHaveURL(/\/login\/enrol/);
  await expect(user.locator('code').first()).toHaveText(/[A-Z2-7]{4}/);
  secret = (await user.locator('code').first().innerText()).replace(/\s/g, '');
  await user.getByRole('button', { name: 'Next' }).click();
  await user.getByLabel('Verification code').fill(await freshCode(secret));
  await user.getByRole('button', { name: 'Next' }).click();
  await user.getByText('I have saved my recovery codes').click();
  await user.getByRole('button', { name: 'Continue to the console' }).click();
  await expect(user).toHaveURL(/\/$/);

  // Signing out and in again asks for the enrolled second factor.
  await user.locator('.lf-dock__account').click();
  await user.getByRole('button', { name: 'Sign out' }).click();
  await expect(user).toHaveURL(/\/login$/);
  await signIn(user, email, password, secret);
  await expect(user).toHaveURL(/\/$/);
  await expect(user.getByRole('heading', { level: 1 })).toBeVisible();
});

test('M1 exit: role differences are visible', async () => {
  // An Auditor sees Role management read-only: the members are listed, but there is nothing to add, select or act on.
  await user.goto('/settings/role-management');
  await expect(user.getByRole('row', { name: /Ines Iqbal/ })).toBeVisible();
  await expect(user.getByRole('button', { name: 'Add members' })).toHaveCount(0);
  await expect(user.getByRole('button', { name: 'Remove members' })).toHaveCount(0);
  await expect(user.getByRole('button', { name: /^Actions for / })).toHaveCount(0);
  await expect(user.getByRole('checkbox')).toHaveCount(0);
  await expectAccessible(user, 'role management, read-only');

  // The server refuses the change the page doesn't offer.
  const session = await (await user.request.get('/api/v1/session')).json();
  const refused = await user.request.post('/api/v1/users', {
    headers: { 'X-CSRF-Token': session.csrfToken },
    data: { displayName: 'Not Allowed', email: `no.${Date.now()}@corp.example.com`, roleId: null, scope: null, signInMethod: 'password' },
  });
  expect(refused.status()).toBe(403);
  expect((await refused.json()).code).toBe('forbidden.permission');

  // The administrator has the actions on the same page.
  await admin.goto('/settings/role-management');
  await expect(admin.getByRole('button', { name: 'Add members' })).toBeVisible();
  await expect(admin.getByRole('button', { name: 'Actions for Ines Iqbal' })).toBeVisible();
});

test('M1 exit: the audit chain verifies', async () => {
  const session = await (await admin.request.get('/api/v1/session')).json();
  const run = await admin.request.post('/api/v1/testing/run-job/core.audit_log.verify', { headers: { 'X-CSRF-Token': session.csrfToken }, data: {} });
  expect(run.status()).toBe(200);
  expect((await run.json()).status).toBe('succeeded');

  const integrity = await (await admin.request.get('/api/v1/audit-log/integrity')).json();
  expect(integrity.result).toBe('ok');

  // The Logs page shows no integrity warning, and the new user's sign-up steps are in the log it verified.
  await admin.goto('/settings/logs');
  await expect(admin.getByText(/failed its integrity check/)).toHaveCount(0);
  await expect(admin.getByText(/added user Ines Iqbal$/).first()).toBeVisible();
});
