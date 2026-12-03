import { expect, test, type Browser, type Page } from '@playwright/test';
import { adminEmail, adminPassword } from './setup';
import { expectAccessible, freshCode, signInAdmin } from './helpers';

/**
 * TC-LOGIN-18 design conformance (screens/sign-in/login.md): /login/verify, each step of /login/enrol, /login/password and /login/help, in
 * light, dark and high contrast at 1440, 860 and 620 px. Each state is captured to artifacts/screenshots/login/ for approval beside /login,
 * checked for horizontal overflow and with axe. The screenshots are not compared with a baseline: approving them is a person's decision.
 */
test.describe.configure({ mode: 'serial' });

const themes = ['light', 'dark', 'hc'] as const;
const widths = [1440, 860, 620];
const shots = '../../artifacts/screenshots/login';

async function capture(page: Page, name: string, theme: string) {
  for (const width of widths) {
    await page.setViewportSize({ width, height: 900 });
    await expect(page.locator('html')).toHaveAttribute('data-theme', theme === 'light' ? /^(light)?$/ : theme);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow, `${name} ${theme} ${width}: horizontal overflow`).toBeLessThanOrEqual(0);
    await page.screenshot({ path: `${shots}/${name}-${theme}-${width}.png`, fullPage: true });
  }

  await page.setViewportSize({ width: 1440, height: 900 });
  await expectAccessible(page, `${name} (${theme})`);
}

async function themedPage(browser: Browser, theme: string, address: string): Promise<Page> {
  const context = await browser.newContext({ extraHTTPHeaders: { 'X-Test-Remote-Address': address } });
  await context.addInitScript((t) => window.localStorage.setItem('lepide.theme', t), theme);
  return context.newPage();
}

let admin: Page;

test.beforeAll(async ({ browser }) => {
  admin = await (await browser.newContext({ extraHTTPHeaders: { 'X-Test-Remote-Address': '198.51.100.70' } })).newPage();
  await signInAdmin(admin, adminEmail, adminPassword);
});

test.afterAll(async () => {
  await admin.context().close();
});

async function newUserTemporaryPassword(email: string): Promise<string> {
  const session = await (await admin.request.get('/api/v1/session')).json();
  const roles = await (await admin.request.get('/api/v1/roles?limit=1000')).json();
  const analyst = roles.items.find((r: { name: string }) => r.name === 'Analyst');
  const created = await admin.request.post('/api/v1/users', {
    headers: { 'X-CSRF-Token': session.csrfToken },
    data: { displayName: 'Theo Tan', email, roleId: analyst.id, scope: null, signInMethod: 'password' },
  });
  expect(created.status()).toBe(201);
  return (await created.json()).temporaryPassword as string;
}

for (const [i, theme] of themes.entries()) {
  test(`TC-LOGIN-18 sign-in steps in ${theme} at ${widths.join(', ')} px`, async ({ browser }) => {
    const page = await themedPage(browser, theme, `198.51.100.${71 + i}`);

    await page.goto('/login/help');
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    await capture(page, 'help', theme);

    // /login/password and each step of /login/enrol, as a new user signing in with a temporary password.
    const email = `theo.${theme}.${Date.now()}@corp.example.com`;
    const temporary = await newUserTemporaryPassword(email);
    await page.goto('/login');
    await page.getByLabel('Email').fill(email);
    await page.getByLabel('Password', { exact: true }).fill(temporary);
    await page.getByRole('button', { name: /sign in/i }).click();
    await expect(page).toHaveURL(/\/login\/password/);
    await capture(page, 'password', theme);

    const password = `Theo-${theme}-Password-2026`;
    await page.getByLabel('New password', { exact: true }).fill(password);
    await page.getByLabel('Confirm new password').fill(password);
    await page.getByRole('button', { name: 'Change password' }).click();
    await expect(page).toHaveURL(/\/login\/enrol/);
    await expect(page.locator('code').first()).toHaveText(/[A-Z2-7]{4}/);
    await capture(page, 'enrol-1-scan', theme);
    const secret = (await page.locator('code').first().innerText()).replace(/\s/g, '');
    await page.getByRole('button', { name: 'Next' }).click();
    await expect(page.getByLabel('Verification code')).toBeVisible();
    await capture(page, 'enrol-2-code', theme);
    await page.getByLabel('Verification code').fill(await freshCode(secret));
    await page.getByRole('button', { name: 'Next' }).click();
    await expect(page.getByText('I have saved my recovery codes')).toBeVisible();
    await capture(page, 'enrol-3-recovery', theme);
    await page.context().close();

    // /login/verify, as the administrator.
    const verify = await themedPage(browser, theme, `198.51.100.${81 + i}`);
    await verify.goto('/login');
    await verify.getByLabel('Email').fill(adminEmail);
    await verify.getByLabel('Password', { exact: true }).fill(adminPassword);
    await verify.getByRole('button', { name: /sign in/i }).click();
    await expect(verify).toHaveURL(/\/login\/verify/);
    await capture(verify, 'verify', theme);
    await verify.context().close();
  });
}
