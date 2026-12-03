import { expect, test, type Page } from '@playwright/test';
import { adminEmail, adminPassword } from './setup';
import { expectAccessible, freshCode, signIn, signInAdmin } from './helpers';

/** core.md §9.9 account menu (Change password, Recovery codes) and §9.5 licence banners, as a new local user made for this file. */
test.describe.configure({ mode: 'serial' });

const email = `omar.${Date.now()}@corp.example.com`;
let password = '';
let secret = '';
let page: Page;

async function openAccountMenu() {
  await page.locator('.lf-dock__account').click();
}

test.beforeAll(async ({ browser }) => {
  // The administrator adds the user; the user then replaces the temporary password and enrols, as in TC-LOGIN-02.
  const admin = await (await browser.newContext()).newPage();
  await signInAdmin(admin, adminEmail, adminPassword);
  const session = await (await admin.request.get('/api/v1/session')).json();
  const roles = await (await admin.request.get('/api/v1/roles?limit=1000')).json();
  const analyst = roles.items.find((r: { name: string }) => r.name === 'Analyst');
  const created = await admin.request.post('/api/v1/users', {
    headers: { 'X-CSRF-Token': session.csrfToken },
    data: { displayName: 'Omar Ortiz', email, roleId: analyst.id, scope: null, signInMethod: 'password' },
  });
  expect(created.status()).toBe(201);
  const temporary = (await created.json()).temporaryPassword as string;
  await admin.context().close();

  page = await (await browser.newContext()).newPage();
  await page.goto('/login');
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password', { exact: true }).fill(temporary);
  await page.getByRole('button', { name: /sign in/i }).click();
  password = 'Omar-First-Password-2026';
  await page.getByLabel('New password', { exact: true }).fill(password);
  await page.getByLabel('Confirm new password').fill(password);
  await page.getByRole('button', { name: 'Change password' }).click();
  await expect(page).toHaveURL(/\/login\/enrol/);
  await expect(page.locator('code').first()).toHaveText(/[A-Z2-7]{4}/);
  secret = (await page.locator('code').first().innerText()).replace(/\s/g, '');
  await page.getByRole('button', { name: 'Next' }).click();
  await page.getByLabel('Verification code').fill(await freshCode(secret));
  await page.getByRole('button', { name: 'Next' }).click();
  await page.getByText('I have saved my recovery codes').click();
  await page.getByRole('button', { name: 'Continue to the console' }).click();
  await expect(page).toHaveURL(/\/$/);
});

test.afterAll(async () => {
  await page.context().close();
});

test('Change password: a wrong current password is refused on its field; the new password then signs in', async () => {
  await openAccountMenu();
  await page.getByRole('button', { name: 'Change password' }).click();
  const dialog = page.getByRole('dialog', { name: 'Change password' });
  await expectAccessible(page, 'change password dialog');

  await dialog.getByLabel('Current password').fill('not-my-password');
  await dialog.getByLabel('New password', { exact: true }).fill('Omar-Second-Password-2026');
  await dialog.getByLabel('Confirm new password').fill('Omar-Second-Password-2026');
  await dialog.getByRole('button', { name: 'Change password' }).click();
  await expect(dialog.getByText('The current password is incorrect.')).toBeVisible();

  await dialog.getByLabel('Current password').fill(password);
  await dialog.getByRole('button', { name: 'Change password' }).click();
  await expect(page.getByText('Password changed')).toBeVisible();
  await expect(dialog).toHaveCount(0);
  password = 'Omar-Second-Password-2026';

  await openAccountMenu();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page).toHaveURL(/\/login$/);
  await signIn(page, email, password, secret);
  await expect(page).toHaveURL(/\/$/);
});

test('Recovery codes: a current code gives ten new codes once; a new code then signs in', async () => {
  await openAccountMenu();
  await page.getByRole('button', { name: 'Recovery codes' }).click();
  const dialog = page.getByRole('dialog', { name: 'Recovery codes' });
  await dialog.getByLabel('Verification code').fill('000000');
  await dialog.getByRole('button', { name: 'Create new codes' }).click();
  await expect(dialog.getByText("That code isn't right. Enter the current code from your authenticator app.")).toBeVisible();

  await dialog.getByLabel('Verification code').fill(await freshCode(secret));
  await dialog.getByRole('button', { name: 'Create new codes' }).click();
  const codes = dialog.getByLabel('Recovery codes').locator('code');
  await expect(codes).toHaveCount(10);
  await expectAccessible(page, 'new recovery codes');
  const code = (await codes.first().innerText()).trim();
  await dialog.getByRole('button', { name: 'Close' }).last().click();

  await openAccountMenu();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: /sign in/i }).click();
  await expect(page).toHaveURL(/\/login\/verify/);
  await page.getByRole('button', { name: /recovery code/i }).click();
  await page.getByLabel('Recovery code').fill(code);
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page).toHaveURL(/\/$/);
});
