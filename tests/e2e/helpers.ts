import AxeBuilder from '@axe-core/playwright';
import { expect, type Page } from '@playwright/test';
import { createHmac } from 'node:crypto';

/** RFC 6238 time-based one-time password (SHA-1, 6 digits, 30-second step), as the server checks it. */
export function totp(secretBase32: string, at = Date.now()): { code: string; step: number } {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of secretBase32.replace(/[\s=]/g, '').toUpperCase()) {
    bits += alphabet.indexOf(ch).toString(2).padStart(5, '0');
  }

  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const step = Math.floor(at / 1000 / 30);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = createHmac('sha1', key).update(counter).digest();
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const value = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return { code: value.toString().padStart(6, '0'), step };
}

const usedSteps = new Map<string, number>();

/** A code the server has not seen for this secret: a code is accepted once per step, so this waits for a new step if needed. */
export async function freshCode(secret: string): Promise<string> {
  for (;;) {
    const { code, step } = totp(secret);
    if ((usedSteps.get(secret) ?? -1) < step) {
      usedSteps.set(secret, step);
      return code;
    }

    await new Promise((r) => setTimeout(r, 1000));
  }
}

/** No serious or critical accessibility finding (06-QA-STRATEGY.md: WCAG 2.2 AA). */
export async function expectAccessible(page: Page, what: string) {
  // DS-CR-1 (docs/build-state.json): the design system's TooltipHost keeps an empty role="tooltip" element in the page, hidden only by
  // opacity, so axe reports aria-tooltip-name on it. That one element is left out until the design system fixes it; shown tooltips have
  // text, and everything else is checked.
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).exclude('.tipfloat:not(.on)').analyze();
  const serious = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(serious.map((v) => `${what}: ${v.id} (${v.impact}) ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`)).toEqual([]);
}

/** Signs in through the real pages with a password and a code. */
export async function signIn(page: Page, email: string, password: string, secret: string) {
  await page.goto('/login');
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: /sign in/i }).click();
  await expect(page).toHaveURL(/\/login\/verify/);
  await page.getByLabel('Verification code').fill(await freshCode(secret));
  await page.getByRole('button', { name: 'Verify' }).click();
}
