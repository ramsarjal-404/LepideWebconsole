import { expect, request, test, type Page } from '@playwright/test';
import { adminEmail, adminPassword } from './setup';
import { expectAccessible, signInAdmin } from './helpers';

/** settings-role-management.md (M1 cases), as the built-in administrator. Names and addresses use the reserved example domain only. */
test.describe.configure({ mode: 'serial' });

let page: Page;

test.beforeAll(async ({ browser }) => {
  page = await (await browser.newContext()).newPage();
  await signInAdmin(page, adminEmail, adminPassword);
});

test.afterAll(async () => {
  await page.context().close();
});

/** Adds a local user through the API with the signed-in session (for cases that need several members), and returns the temporary password. */
async function seedUser(displayName: string, email: string, role = 'Analyst'): Promise<string> {
  return page.evaluate(
    async ({ displayName, email, role }) => {
      const session = await (await fetch('/api/v1/session')).json();
      const roles = await (await fetch('/api/v1/roles')).json();
      const roleId = roles.items.find((r: { name: string }) => r.name === role).id;
      const response = await fetch('/api/v1/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrfToken, 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({ displayName, email, roleId, scope: null, signInMethod: 'password' }),
      });
      if (!response.ok) throw new Error(`seed ${email}: ${response.status}`);
      return (await response.json()).temporaryPassword as string;
    },
    { displayName, email, role },
  );
}

async function openRoleManagement() {
  await page.goto('/settings/role-management');
  await expect(page.getByRole('heading', { name: 'Role management' })).toBeVisible();
}

async function apiWith(key: string) {
  const context = await request.newContext({ baseURL: page.url().replace(/\/settings.*$/, ''), ignoreHTTPSErrors: true, extraHTTPHeaders: { Authorization: `Bearer ${key}` } });
  const status = (await context.get('/api/v1/session')).status();
  await context.dispose();
  return status;
}

test('TC-SETTINGS-ROLE-MANAGEMENT-01 adds a local user with role Analyst; the password is shown once; the change is audited', async () => {
  await page.getByRole('link', { name: 'Settings' }).click();
  await page.getByRole('link', { name: 'Role management' }).click();
  await expect(page).toHaveURL(/\/settings\/role-management$/);
  await expectAccessible(page, '/settings/role-management');

  await page.getByRole('button', { name: 'Add members' }).click();
  const dialog = page.getByRole('dialog', { name: 'Add local user' });
  await dialog.getByLabel('Full name').fill('Ann Lee');
  await dialog.getByLabel('Email').fill('ann.lee@corp.example.com');
  await dialog.getByRole('combobox', { name: 'Role' }).click();
  await page.getByRole('option', { name: 'Analyst' }).click();
  await expectAccessible(page, 'add local user dialog');
  await dialog.getByRole('button', { name: 'Add user' }).click();

  const shown = page.getByRole('dialog', { name: 'Temporary password' });
  await expect(shown).toContainText('Give this password to Ann Lee. It works for 72 hours and is not shown again.');
  await expect(shown.locator('code')).toHaveText(/\S{12,}/);
  await shown.getByRole('button', { name: 'Close' }).last().click();

  const row = page.getByRole('row', { name: /Ann Lee/ });
  await expect(row).toContainText('Local user');
  await expect(row).toContainText('Analyst');

  await page.goto('/settings/logs');
  // core.user.created and core.role_assignment.created, as the log shows them.
  await expect(page.getByText(/added user Ann Lee$/).first()).toBeVisible();
  await expect(page.getByText(/added member Ann Lee with role Analyst$/).first()).toBeVisible();
});

test('TC-SETTINGS-ROLE-MANAGEMENT-04 the built-in administrator and own row have their actions disabled with reasons', async () => {
  await openRoleManagement();
  // The built-in administrator is the signed-in user here, so its row carries the built-in reasons.
  const row = page.getByRole('row').filter({ has: page.getByText('Built-in', { exact: true }) });
  await row.getByRole('button', { name: /Actions for/ }).click();
  const menu = page.getByRole('menu');
  for (const item of ['Change role', 'Disable', 'Remove']) {
    const control = menu.getByRole('menuitem', { name: item, exact: true });
    await expect(control).toBeDisabled();
    await expect(control).toHaveAttribute('data-tip', "The built-in administrator can't be changed or removed.");
  }

  await expect(menu.getByRole('menuitem', { name: 'Reset password' })).toHaveAttribute('data-tip', 'The built-in administrator is reset on the server with Lepide.Admin.');
  await expectAccessible(page, 'row menu');
  await page.keyboard.press('Escape');
});

test('TC-SETTINGS-ROLE-MANAGEMENT-08 reset password asks first, then shows a temporary password; the old one stops working', async ({ browser }) => {
  const first = await seedUser('Raj Patel', 'raj.patel@corp.example.com');
  await openRoleManagement();
  await page.getByRole('row', { name: /Raj Patel/ }).getByRole('button', { name: /Actions for/ }).click();
  await page.getByRole('menuitem', { name: 'Reset password' }).click();
  const confirm = page.getByRole('dialog', { name: 'Reset password for Raj Patel?' });
  await expect(confirm).toContainText('Raj is signed out everywhere and must sign in with a new temporary password.');
  await confirm.getByRole('button', { name: 'Reset password' }).click();
  const shown = page.getByRole('dialog', { name: 'Temporary password' });
  const second = (await shown.locator('code').innerText()).trim();
  expect(second).not.toBe(first);
  await shown.getByRole('button', { name: 'Close' }).last().click();

  const other = await (await browser.newContext()).newPage();
  await other.goto(page.url().replace(/\/settings.*$/, '/login'));
  await other.getByLabel('Email').fill('raj.patel@corp.example.com');
  await other.getByLabel('Password', { exact: true }).fill(first);
  await other.getByRole('button', { name: /sign in/i }).click();
  await expect(other).toHaveURL(/\/login$/);
  await expect(other.getByRole('alert').or(other.getByText(/isn't right|incorrect|not right/i)).first()).toBeVisible();
  await other.context().close();
});

test('TC-SETTINGS-ROLE-MANAGEMENT-06 removes three selected members at once', async () => {
  for (const [name, email] of [
    ['Bea Chen', 'bea.chen@corp.example.com'],
    ['Cal Diaz', 'cal.diaz@corp.example.com'],
    ['Dee Evans', 'dee.evans@corp.example.com'],
  ] as const) {
    await seedUser(name, email);
  }

  await openRoleManagement();
  await expect(page.getByRole('button', { name: 'Remove members' })).toBeDisabled();
  for (const name of ['Bea Chen', 'Cal Diaz', 'Dee Evans']) {
    // The design system draws its box over the input: click the box, as a person does.
    const row = page.getByRole('row', { name: new RegExp(name) });
    await row.locator('label.lf-check').click();
    await expect(row.getByRole('checkbox')).toBeChecked();
  }

  await page.getByRole('button', { name: 'Remove members' }).click();
  const confirm = page.getByRole('dialog', { name: 'Remove 3 members?' });
  await expectAccessible(page, 'remove members dialog');
  await confirm.getByRole('button', { name: 'Remove members' }).click();
  await expect(page.getByText('3 members removed')).toBeVisible();
  for (const name of ['Bea Chen', 'Cal Diaz', 'Dee Evans']) {
    await expect(page.getByRole('row', { name: new RegExp(name) })).toHaveCount(0);
  }
});

test('TC-SETTINGS-ROLE-MANAGEMENT-09 adds a custom role with two Core permissions', async () => {
  await openRoleManagement();
  await page.getByRole('tab', { name: /Roles/ }).click();
  await page.getByRole('button', { name: 'Add role' }).click();
  const dialog = page.getByRole('dialog', { name: 'Add role' });
  await dialog.getByLabel('Name').fill('Helpdesk');
  await dialog.locator('label', { hasText: 'core.users.view' }).click();
  await dialog.locator('label', { hasText: 'core.roles.view' }).click();
  await expectAccessible(page, 'add role dialog');
  await dialog.getByRole('button', { name: 'Add role' }).click();
  await expect(page.getByText('Role added')).toBeVisible();
  await expect(page.getByRole('row', { name: /Helpdesk/ })).toContainText('Custom');
});

test('TC-SETTINGS-ROLE-MANAGEMENT-11 and -26 create, use, rotate and revoke an API key', async () => {
  await openRoleManagement();
  await page.getByRole('tab', { name: /API keys/ }).click();
  await expect(page.getByText('No API keys yet')).toBeVisible();
  await page.getByRole('button', { name: 'Create API key' }).first().click();
  const dialog = page.getByRole('dialog', { name: 'Create API key' });
  await dialog.getByLabel('Name').fill('Reporting export');
  await dialog.getByRole('combobox', { name: 'Role' }).click();
  await page.getByRole('option', { name: 'Auditor' }).click();
  await expectAccessible(page, 'create API key dialog');
  await dialog.getByRole('button', { name: 'Create API key' }).click();

  const created = page.getByRole('dialog', { name: 'API key created' });
  await expect(created).toContainText('Copy this key now. It is not shown again.');
  const key = (await created.getByTestId('api-key-secret').innerText()).trim();
  expect(key).toMatch(/^lpk_[0-9a-f]{12}_[0-9A-Za-z]{40}$/);
  await created.getByRole('button', { name: 'Close' }).last().click();
  expect(await apiWith(key)).toBe(200);

  await page.getByRole('button', { name: 'Rotate Reporting export' }).click();
  await page.getByRole('dialog', { name: 'Rotate Reporting export?' }).getByRole('button', { name: 'Rotate key' }).click();
  const rotated = page.getByRole('dialog', { name: 'New API key' });
  const newKey = (await rotated.getByTestId('api-key-secret').innerText()).trim();
  await rotated.getByRole('button', { name: 'Close' }).last().click();
  expect(newKey).not.toBe(key);
  expect(await apiWith(key)).toBe(401);
  expect(await apiWith(newKey)).toBe(200);
  await expect(page.getByRole('row', { name: /Reporting export/ })).toContainText('Administrator');

  await page.getByRole('button', { name: 'Revoke Reporting export' }).click();
  await page.getByRole('dialog', { name: 'Revoke Reporting export?' }).getByRole('button', { name: 'Revoke key' }).click();
  await expect(page.getByRole('row', { name: /Reporting export/ })).toContainText('Revoked');
  expect(await apiWith(newKey)).toBe(401);
});
