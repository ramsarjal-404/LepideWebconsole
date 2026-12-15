import { expect, test, type Browser, type Page } from '@playwright/test';
import { adminEmail, adminPassword } from './setup';
import { expectAccessible, signInAdmin } from './helpers';

/**
 * Cases that move the server's clock with the Testing hook (core.md §9.14), and Home's keyboard and width cases. This file runs last (99-, D-M4-27):
 * once the clock has moved, codes worked out from the real time no longer match the server's.
 */
test.describe.configure({ mode: 'serial' });

let admin: Page;
const userEmail = `lena.${Date.now()}@corp.example.com`;
const userPassword = 'Lena-Own-Password-2026';

/** A fresh page that signs in from its own documentation address, so the per-address limits of other files don't apply. */
async function freshPage(browser: Browser, address: string): Promise<Page> {
  const context = await browser.newContext({ extraHTTPHeaders: { 'X-Test-Remote-Address': address } });
  return context.newPage();
}

async function advance(seconds: number) {
  const session = await (await admin.request.get('/api/v1/session')).json();
  const response = await admin.request.post('/api/v1/testing/advance-time', { headers: { 'X-CSRF-Token': session.csrfToken }, data: { seconds } });
  expect(response.status()).toBe(204);
}

async function submitPassword(page: Page, password: string) {
  await page.getByLabel('Email').fill(userEmail);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: /sign in/i }).click();
}

test.beforeAll(async ({ browser }) => {
  admin = await freshPage(browser, '198.51.100.40');
  await signInAdmin(admin, adminEmail, adminPassword);

  // A local user with a password of their own (the temporary one is replaced through the API's sign-in steps by the user page below).
  const session = await (await admin.request.get('/api/v1/session')).json();
  const roles = await (await admin.request.get('/api/v1/roles?limit=1000')).json();
  const analyst = roles.items.find((r: { name: string }) => r.name === 'Analyst');
  const created = await admin.request.post('/api/v1/users', {
    headers: { 'X-CSRF-Token': session.csrfToken },
    data: { displayName: 'Lena Lund', email: userEmail, roleId: analyst.id, scope: null, signInMethod: 'password' },
  });
  expect(created.status()).toBe(201);
  const temporary = (await created.json()).temporaryPassword as string;

  const user = await freshPage(browser, '198.51.100.41');
  await user.goto('/login');
  await submitPassword(user, temporary);
  await expect(user).toHaveURL(/\/login\/password/);
  await user.getByLabel('New password', { exact: true }).fill(userPassword);
  await user.getByLabel('Confirm new password').fill(userPassword);
  await user.getByRole('button', { name: 'Change password' }).click();
  await expect(user).toHaveURL(/\/login\/enrol/);
  await user.context().close();
});

test.afterAll(async () => {
  await admin.context().close();
});

test('TC-HOME-09 Home works from the keyboard alone, with visible focus, in reading order', async () => {
  await admin.goto('/');
  await expect(admin.getByRole('heading', { level: 1 })).toBeVisible();
  await expectAccessible(admin, 'home');

  // Every element Tab reaches, in turn, until focus comes round again. At M1 no module is built, so Home has no tiles yet; the sidebar
  // and the page content are walked together, and tiles join the walk when the first module exists.
  const visited: { name: string; index: number; visible: boolean }[] = [];
  await admin.locator('body').focus();
  for (let i = 0; i < 60; i++) {
    await admin.keyboard.press('Tab');
    const step = await admin.evaluate(() => {
      const el = document.activeElement as HTMLElement | null;
      if (!el || el === document.body) return null;
      const style = getComputedStyle(el);
      const visible = (style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0) || style.boxShadow !== 'none';
      const all = Array.from(document.querySelectorAll('*'));
      return { name: (el.getAttribute('aria-label') ?? el.textContent ?? '').trim().slice(0, 40), index: all.indexOf(el), visible };
    });
    if (!step || (visited.length > 0 && step.index === visited[0]!.index)) break;
    visited.push(step);
  }

  for (const name of ['Home', 'Settings', 'Administrator']) {
    expect(visited.some((v) => v.name.endsWith(name)), `${name} is reached`).toBe(true);
  }

  expect(visited.filter((v) => !v.visible).map((v) => v.name)).toEqual([]);
  // Reading order: Tab follows the document order.
  const order = visited.map((v) => v.index);
  expect(order).toEqual([...order].sort((x, y) => x - y));
});

test('TC-HOME-10 Home has no horizontal scroll at 1100 px and 620 px', async () => {
  for (const width of [1100, 620]) {
    await admin.setViewportSize({ width, height: 900 });
    await admin.goto('/');
    await expect(admin.getByRole('heading', { level: 1 })).toBeVisible();
    const overflow = await admin.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow, `horizontal overflow at ${width} px`).toBeLessThanOrEqual(0);
  }

  await admin.setViewportSize({ width: 1440, height: 900 });
});

test('TC-LOGIN-06 five wrong passwords lock the account silently for 15 minutes', async ({ browser }) => {
  const page = await freshPage(browser, '198.51.100.42');
  await page.goto('/login');
  for (let i = 0; i < 5; i++) {
    await submitPassword(page, `wrong-password-${i}`);
    await expect(page.getByText('The email or password is incorrect.')).toBeVisible();
  }

  // The right password while locked gets the same answer, and nothing mentions a lock.
  await submitPassword(page, userPassword);
  await expect(page.getByText('The email or password is incorrect.')).toBeVisible();
  await expect(page.getByText(/lock/i)).toHaveCount(0);
  await expect(page).toHaveURL(/\/login$/);

  await advance(15 * 60 + 5);
  await submitPassword(page, userPassword);
  await expect(page).toHaveURL(/\/login\/(verify|enrol)/);
  await page.context().close();
});

test('TC-LOGIN-09 a verification step left for more than 5 minutes times out', async ({ browser }) => {
  const page = await freshPage(browser, '198.51.100.43');
  await page.goto('/login');
  await page.getByLabel('Email').fill(adminEmail);
  await page.getByLabel('Password', { exact: true }).fill(adminPassword);
  await page.getByRole('button', { name: /sign in/i }).click();
  await expect(page).toHaveURL(/\/login\/verify/);

  await advance(6 * 60);
  await page.getByLabel('Verification code').fill('123456');
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page).toHaveURL(/\/login\?reason=timeout/);
  await expect(page.getByText('Your sign-in timed out. Enter your email and password again.')).toBeVisible();
  await page.context().close();
});
