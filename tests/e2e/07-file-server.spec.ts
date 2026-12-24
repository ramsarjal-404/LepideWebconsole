import { expect, test, type Page } from '@playwright/test';
import { adminEmail, adminPassword } from './setup';
import { expectAccessible, signInAdmin } from './helpers';
import { FakeCollector } from './fakeCollector';

/**
 * settings-add-data-source*.md (M4): the Add data source page and the four file server tabs, as the built-in administrator, against the
 * deployed build. Hosts are fixtures (lab.lepide.test); no collector is installed. Update agent talks to a scripted one.
 */
test.describe.configure({ mode: 'serial' });

let page: Page;

test.beforeAll(async ({ browser }) => {
  page = await (await browser.newContext()).newPage();
  await signInAdmin(page, adminEmail, adminPassword);
});

test.afterAll(async () => {
  await page.context().close();
});

test('TC-SETTINGS-ADD-DATA-SOURCE-01 and 03 Settings opens Add data source, and the File server tile opens its page', async () => {
  await page.getByRole('link', { name: 'Settings' }).click();
  await expect(page).toHaveURL(/\/settings\/add-data-source$/);
  await expect(page.getByRole('heading', { name: 'Add data source' })).toBeVisible();
  await expect(page.getByText('File server', { exact: true })).toBeVisible();
  await expectAccessible(page, '/settings/add-data-source');

  await page.getByText('File server', { exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/add-data-source\/file-server$/);
  await expect(page.getByRole('heading', { name: 'All file servers' })).toBeVisible();
  await expectAccessible(page, '/settings/add-data-source/file-server');
});

test('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-01 and 03 a file server is added, and a bad name is refused in the dialog', async () => {
  await page.goto('/settings/add-data-source/file-server');
  await page.getByRole('button', { name: 'Add file server' }).first().click();
  const dialog = page.getByRole('dialog', { name: 'Add file server' });
  await dialog.getByRole('button', { name: 'Add file server' }).click();
  await expect(dialog.getByText("Enter the file server's name or IP address.")).toBeVisible();

  await dialog.getByLabel('File server name or IP').fill('fs-e2e.lab.lepide.test');
  await dialog.getByRole('button', { name: 'Add file server' }).click();
  await expect(dialog).toBeHidden({ timeout: 30_000 });
  await expect(page.getByText('File server added').first()).toBeVisible();

  const install = page.getByRole('dialog', { name: 'Install agent' });
  await expect(install).toBeVisible();
  await expect(install.getByText(/Each command works once and expires on/)).toBeVisible({ timeout: 15_000 });
  const arriving = page.waitForEvent('download');
  await install.getByRole('button', { name: 'Download installer' }).click();
  expect((await arriving).suggestedFilename()).toMatch(/^LepideCollector-\d+\.\d+\.\d+-x64\.msi$/);
  await install.getByRole('button', { name: 'Close' }).last().click();

  const row = page.getByRole('row', { name: /fs-e2e\.lab\.lepide\.test/ });
  await expect(row).toBeVisible();
  await expect(row.getByText('In progress')).toBeVisible();
});

test('Remove file servers removes the ticked file server and reports it', async () => {
  await page.goto('/settings/add-data-source/file-server');
  const row = page.getByRole('row', { name: /fs-e2e\.lab\.lepide\.test/ });
  // The design system draws its box over the input: click the box, as a person does (as in 03-role-management).
  await row.locator('label.lf-check').click();
  await expect(row.getByRole('checkbox')).toBeChecked();
  await expect(page.getByText('1 selected')).toBeVisible();
  await page.getByRole('button', { name: 'Remove file servers' }).click();
  await page.getByRole('dialog', { name: 'Remove 1 file server?' }).getByRole('button', { name: 'Remove' }).click();
  await expect(page.getByText('Removed 1 file server')).toBeVisible();
  await expect(page.getByRole('row', { name: /fs-e2e\.lab\.lepide\.test/ })).toBeHidden();
});

test('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-07 Update agent ends as Installed, or as Failed with the reason', async () => {
  const host = 'fs-update.lab.lepide.test';
  await page.goto('/settings/add-data-source/file-server');
  await page.getByRole('button', { name: 'Add file server' }).first().click();
  const dialog = page.getByRole('dialog', { name: 'Add file server' });
  await dialog.getByLabel('File server name or IP').fill(host);
  await dialog.getByRole('button', { name: 'Add file server' }).click();
  const install = page.getByRole('dialog', { name: 'Install agent' });
  const command = install.getByText(/ENROLMENT_TOKEN=/).first();
  await expect(command).toBeVisible({ timeout: 30_000 });
  const token = /ENROLMENT_TOKEN="?([^"\s]+)/.exec(await command.innerText())![1]!;
  const collector = new FakeCollector('0.9.0');
  await collector.enrol(token, host);
  await collector.heartbeat();
  await page.goto('/settings/add-data-source/file-server');

  const row = page.getByRole('row', { name: /fs-update\.lab\.lepide\.test/ });
  const update = async () => {
    await row.locator('label.lf-check').click();
    await page.getByRole('button', { name: 'Update agent' }).click();
    await expect(page.getByText('Agent update started on 1 file server').last()).toBeVisible();
    await expect(row.getByText('In progress')).toBeVisible();
  };
  await expect(row.getByText('Installed', { exact: true })).toBeVisible();

  await update();
  await collector.answer(await collector.updateCommand(), 'failed', { reason: 'update.package_rejected' });
  await expect(row.getByText('Failed', { exact: true })).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText(`The agent on ${host} was not updated`)).toBeVisible();
  await expect(row.locator('[data-tip^="The collector refused the update package"]')).toBeVisible();

  await update();
  const sent = await collector.updateCommand();
  expect(await collector.packageMatches(sent)).toBe(true);
  await collector.heartbeat('0.9.0', { status: 'installing', error: null });
  await collector.answer(sent, 'completed', { status: 'installing' });
  await collector.heartbeat('1.0.0');
  await expect(row.getByText('Installed', { exact: true })).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText(`The agent on ${host} is up to date`)).toBeVisible();

  await row.locator('label.lf-check').click();
  await page.getByRole('button', { name: 'Update agent' }).click();
  await page.getByRole('button', { name: 'View details' }).last().click();
  await expect(page.getByRole('dialog').getByText('Already up to date')).toBeVisible();
  await page.keyboard.press('Escape');
});

test('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-RULES-01, 03 and 05 a policy and an exclude rule are added, disabled and deleted', async () => {
  await page.goto('/settings/add-data-source/file-server/rules');
  await expect(page.getByRole('row', { name: /Temporary and system files/ })).toContainText('Built-in');
  await expectAccessible(page, '/settings/add-data-source/file-server/rules');

  await page.getByRole('tab', { name: 'Policies', exact: true }).click();
  await expect(page).toHaveURL(/view=policies/);
  await page.getByRole('button', { name: 'Add policy' }).click();
  const policy = page.getByRole('dialog', { name: 'Add policy' });
  await policy.getByLabel('Policy name').fill('E2E finance');
  await policy.getByRole('button', { name: 'Add policy' }).click();
  await expect(page.getByText('Policy added')).toBeVisible();

  await page.getByRole('tab', { name: 'Rules', exact: true }).click();
  await page.getByRole('button', { name: 'Add rule' }).click();
  const rule = page.getByRole('dialog', { name: 'Add rule' });
  await rule.getByLabel('Rule name').fill('E2E backups');
  await rule.getByRole('button', { name: 'Add rule' }).click();
  await expect(rule.getByText(/An exclude rule needs at least one path/)).toBeVisible();
  await rule.getByLabel('Processes').fill('backup*.exe');
  await rule.getByRole('button', { name: 'Add rule' }).click();
  await expect(page.getByText('Rule added')).toBeVisible();

  const row = page.getByRole('row', { name: /E2E backups/ });
  await expect(row).toContainText('backup*.exe');
  await row.getByRole('button', { name: 'Row actions' }).click();
  await page.getByRole('menuitem', { name: 'Disable' }).click();
  await expect(row).toContainText('Disabled');
  await row.getByRole('button', { name: 'Row actions' }).click();
  await page.getByRole('menuitem', { name: 'Delete' }).click();
  await page.getByRole('button', { name: 'Delete rule' }).click();
  await expect(page.getByRole('row', { name: /E2E backups/ })).toBeHidden();

  await page.getByRole('tab', { name: 'Policies', exact: true }).click();
  await page.getByRole('button', { name: 'Delete E2E finance' }).click();
  await page.getByRole('button', { name: 'Delete policy' }).click();
  await expect(page.getByRole('row', { name: /E2E finance/ })).toBeHidden();
});

test('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-USERS-03 the user group dialog needs a name and a user', async () => {
  await page.goto('/settings/add-data-source/file-server/users');
  await expect(page.getByRole('heading', { name: 'User groups', exact: true })).toBeVisible();
  await expectAccessible(page, '/settings/add-data-source/file-server/users');
  await page.getByRole('button', { name: 'Add user group' }).first().click();
  const dialog = page.getByRole('dialog', { name: 'Add user group' });
  await dialog.getByRole('button', { name: 'Add group' }).click();
  await expect(dialog.getByText('Enter a name for the group.')).toBeVisible();
  await expect(dialog.getByText('Add at least one user.')).toBeVisible();
  await dialog.getByRole('button', { name: 'Cancel' }).click();
});

test('TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-GENERAL-01, 03 and 06 the connection is shown and the buffer limit is checked and saved', async () => {
  await page.goto('/settings/add-data-source/file-server/general');
  await expect(page.getByText('Outbound from the collector')).toBeVisible();
  await expectAccessible(page, '/settings/add-data-source/file-server/general');

  await page.getByRole('tab', { name: 'Collector settings', exact: true }).click();
  await expect(page).toHaveURL(/section=settings/);
  const limit = page.getByRole('textbox', { name: /Local buffer limit/ });
  await limit.fill('0');
  await page.getByRole('button', { name: 'Save changes' }).click();
  await expect(page.getByText('Enter a whole number from 1 to 500.')).toBeVisible();

  await limit.fill('20');
  await page.getByRole('button', { name: 'Save changes' }).click();
  await expect(page.getByText('Collector settings saved')).toBeVisible();
  await page.reload();
  await expect(page.getByRole('textbox', { name: /Local buffer limit/ })).toHaveValue('20');

  await page.getByRole('textbox', { name: /Local buffer limit/ }).fill('10');
  await page.getByRole('button', { name: 'Save changes' }).click();
  await expect(page.getByText('Collector settings saved').last()).toBeVisible();
});
