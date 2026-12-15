import { expect, test, type Page } from '@playwright/test';
import { adminEmail, adminPassword } from './setup';
import { expectAccessible, signInAdmin } from './helpers';

/** settings-general.md, settings-application-url.md and settings-logs.md (M1 cases), as the built-in administrator. */
test.describe.configure({ mode: 'serial' });

// One sign-in for the file: each test uses the same signed-in page (a code is accepted once per 30-second step).
let page: Page;

test.beforeAll(async ({ browser }) => {
  page = await (await browser.newContext()).newPage();
  await signInAdmin(page, adminEmail, adminPassword);
});

test.afterAll(async () => {
  await page.context().close();
});

test('Settings opens its first section; TC-SETTINGS-GENERAL-01 organisation name and time zone are saved and audited', async () => {
  // core.md §8.3: Settings opens the first section the user can see, which is Add data source (item 1) from M4.
  await page.getByRole('link', { name: 'Settings' }).click();
  await expect(page).toHaveURL(/\/settings\/add-data-source$/);
  await page.getByRole('link', { name: 'General settings' }).click();
  await expect(page).toHaveURL(/\/settings\/general$/);
  await expect(page.getByRole('heading', { name: 'General settings' })).toBeVisible();
  await expectAccessible(page, '/settings/general');
  await expect(page.getByRole('button', { name: 'Save settings' })).toBeDisabled();

  await page.getByLabel('Organisation name').fill('Example Group Ltd');
  await page.getByRole('combobox', { name: 'Time zone' }).click();
  await page.getByPlaceholder('Search').last().fill('Kolkata');
  await page.getByRole('option', { name: '(UTC+05:30) Asia/Kolkata' }).click();
  await page.getByRole('button', { name: 'Save settings' }).click();

  await expect(page.getByText('Settings saved')).toBeVisible();
  await page.reload();
  await expect(page.getByLabel('Organisation name')).toHaveValue('Example Group Ltd');
  await expect(page.getByRole('combobox', { name: 'Time zone' })).toContainText('Asia/Kolkata');
});

test('TC-SETTINGS-GENERAL-04 shortening a retention asks first, and Cancel sends nothing', async () => {
  await page.goto('/settings/general');
  await page.getByRole('combobox', { name: 'Keep audit events for' }).click();
  await page.getByRole('option', { name: '6 months' }).click();
  let patched = false;
  page.on('request', (r) => {
    if (r.method() === 'PATCH' && r.url().endsWith('/api/v1/settings')) patched = true;
  });
  await page.getByRole('button', { name: 'Save settings' }).click();

  const dialog = page.getByRole('dialog', { name: 'Shorten retention?' });
  await expect(dialog).toContainText('Audit events older than 6 months will be deleted permanently at the next nightly run.');
  await expectAccessible(page, 'shorten retention dialog');
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.getByRole('button', { name: 'Save settings' })).toBeEnabled();
  expect(patched).toBe(false);
});

test('TC-SETTINGS-GENERAL-09 an allow list that leaves out the caller is refused with their address', async () => {
  await page.setExtraHTTPHeaders({ 'X-Test-Remote-Address': '203.0.113.50' });
  await page.goto('/settings/general');
  await page.getByRole('button', { name: 'Configure' }).click();
  const dialog = page.getByRole('dialog', { name: 'IP allow list' });
  await dialog.getByText('Allow access only from the addresses below').click();
  await dialog.getByLabel('Allowed addresses').fill('198.51.100.0/24');
  await expectAccessible(page, 'IP allow list dialog');
  await dialog.getByRole('button', { name: 'Save allow list' }).click();

  await expect(dialog.getByText('Your current address 203.0.113.50 is not in the list. Add it so you are not locked out.')).toBeVisible();
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.getByText('Off. Access is allowed from any address.')).toBeVisible();
  await page.setExtraHTTPHeaders({});
});

test('TC-SETTINGS-GENERAL-11 logging settings: a size of 0 is refused, 50 is saved and the card locks again', async () => {
  await page.goto('/settings/general');
  await page.getByRole('button', { name: 'Open to edit' }).click();
  const size = page.getByLabel('Max file size');
  await size.fill('0');
  await page.getByRole('button', { name: 'Save logging settings' }).click();
  await expect(page.getByText('Enter a size from 1 to 1,024 MB.')).toBeVisible();

  await size.fill('50');
  await page.getByRole('button', { name: 'Save logging settings' }).click();
  await expect(page.getByText('Logging settings saved')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Open to edit' })).toBeVisible();
  await expect(size).toBeDisabled();
});

test('TC-SETTINGS-APPLICATION-URL-01 and 05: the saved address is shown; an unreachable one asks, and Cancel keeps the typed value', async () => {
  await page.goto('/settings/application-url');
  const field = page.getByRole('textbox', { name: 'Application URL' });
  await expect(field).toHaveValue(/^https:\/\/localhost:\d+$/);
  await expect(page.getByRole('button', { name: 'Update URL' })).toBeDisabled();
  await expectAccessible(page, '/settings/application-url');

  await field.fill('https://unreachable.lab.lepide.test');
  await page.getByRole('button', { name: 'Update URL' }).click();
  const dialog = page.getByRole('dialog', { name: "The console can't be reached at this address" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(field).toHaveValue('https://unreachable.lab.lepide.test');

  await field.fill('http://lepide.example.com');
  await page.getByRole('button', { name: 'Update URL' }).click();
  await expect(page.getByText('The address must start with https://.')).toBeVisible();
});

test('Logs: the platform audit log lists the changes and an entry opens in full, in the tenant time zone', async () => {
  await page.goto('/settings/logs');
  await expect(page.getByRole('heading', { name: 'Logs' })).toBeVisible();
  // The toolbar's count line (the pager repeats it).
  await expect(page.getByText(/^\d[\d,]* entr(y|ies)$/).first()).toBeVisible();
  await expectAccessible(page, '/settings/logs');

  await page.getByRole('searchbox', { name: 'Search actions' }).fill('Organisation name');
  const row = page.getByRole('row').filter({ hasText: 'changed Organisation name' }).first();
  await expect(row).toBeVisible();
  await row.click();

  const drawer = page.getByRole('dialog', { name: 'Log entry' });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText('core.organisation.name')).toBeVisible();
  await expect(drawer.getByText(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/)).toBeVisible();
  await expectAccessible(page, 'log entry drawer');
});
