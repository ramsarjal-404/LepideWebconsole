import { execFileSync } from 'node:child_process';
import { basename, join } from 'node:path';
import { expect, test, type Page } from '@playwright/test';
import { adminEmail, adminPassword } from './setup';
import { expectAccessible, signInAdmin } from './helpers';

/**
 * "All file and folder activity" (auditor.md report 27) on the deployed build. The events are written straight into this run's own
 * throwaway tenant database: no file server or collector is involved, so this proves the report, not the collection.
 */
test.describe.configure({ mode: 'serial' });

let page: Page;
const psql = (database: string, sql: string) =>
  execFileSync('C:\\Program Files\\PostgreSQL\\17\\bin\\psql.exe', ['-w', '-h', 'localhost', '-U', 'postgres', '-d', database, '-v', 'ON_ERROR_STOP=1', '-qAt', '-c', sql], { encoding: 'utf8' }).trim();

test.beforeAll(async ({ browser }) => {
  const prefix = basename(process.env.LEPIDE_E2E_DIR!);
  const tenant = psql('postgres', `select datname from pg_database where starts_with(datname, '${prefix}t_')`);
  expect(tenant).toMatch(/^\S+$/);
  psql(tenant, `
    insert into core.data_sources (id, kind, name, status) values ('00000000-0000-4000-8000-0000000000f8', 'windows_file_server', 'fs-activity.lab.lepide.test', 'healthy');
    select auditor.ensure_partition((now() - interval '1 hour')::date), auditor.ensure_partition(now()::date);
    insert into auditor.audit_events (id, data_source_id, source_kind, occurred_at, received_at, category, operation, actor_name, target_kind, target_path, target_class, what,
                                      where_host, from_ip, outcome, dedupe_key)
    select gen_random_uuid(), '00000000-0000-4000-8000-0000000000f8', 'windows_file_server', now() - make_interval(mins => m), now(), c, o, w, 'file',
           '\\\\fs-activity.lab.lepide.test\\Finance\\' || f, 'file',
           jsonb_build_object('changes', ch::jsonb, 'extra', '{"process":"excel.exe","raw":{"accessMask":"0x1"}}'::jsonb, 'derived', '{}'::jsonb, 'sourceRecords', '["501"]'::jsonb),
           'fs-activity.lab.lepide.test', '192.0.2.14', r, 'e2e' || m
    from (values (4, 'file_activity', 'read', 'sam.roe', 'budget.xlsx', 'success', '[]'),
                 (3, 'file_activity', 'delete', 'ann.lee', 'old plan.docx', 'success', '[]'),
                 (2, 'file_activity', 'read', 'sam.roe', 'salaries.xlsx', 'failure', '[]'),
                 (1, 'file_activity', 'rename', 'ann.lee', 'draft.docx', 'success',
                  '[{"attribute":"path","old":"\\\\\\\\fs-activity.lab.lepide.test\\\\Finance\\\\draft.docx","new":"\\\\\\\\fs-activity.lab.lepide.test\\\\Finance\\\\final.docx"}]')) as v(m, c, o, w, f, r, ch);`);
  page = await (await browser.newContext()).newPage();
  await signInAdmin(page, adminEmail, adminPassword);
});

test.afterAll(async () => {
  await page.context().close();
});

test('Auditor opens the file activity report, newest first', async () => {
  await page.goto('/');
  await page.getByRole('navigation').getByRole('link', { name: 'Auditor' }).click();
  await expect(page).toHaveURL(/\/auditor\/reports\/auditor\.fs_all_activity$/);
  await expect(page.getByRole('heading', { name: 'All file and folder activity' })).toBeVisible();
  await expect(page.getByText('4 records', { exact: true }).first()).toBeVisible();
  await expect(page.getByRole('row').nth(1)).toContainText('Renamed from "draft.docx" to "final.docx"');
  await expectAccessible(page, 'file activity');
  await page.screenshot({ path: join(process.env.LEPIDE_E2E_DIR!, 'file-activity.png') });
});

test('filters narrow it, and a filter that matches nothing says so', async () => {
  await page.getByLabel('Search by who did it').fill('sam');
  await expect(page.getByText('2 records', { exact: true }).first()).toBeVisible();
  await page.getByRole('combobox', { name: 'Outcome' }).click();
  await page.getByRole('option', { name: 'Failed' }).click();
  await expect(page.getByText('1 record', { exact: true }).first()).toBeVisible();
  await page.getByLabel('Search paths').fill('nowhere');
  await expect(page.getByText('No records match the dates and filters.')).toBeVisible();
  await page.getByRole('button', { name: 'Clear filters' }).click();
  await expect(page.getByText('4 records', { exact: true }).first()).toBeVisible();
});

test('TC-AUDITOR-REPORT-RESULTS-09 a row opens by click and by Enter, and Escape closes it', async () => {
  const drawer = page.getByRole('dialog', { name: 'Event details' });
  const row = page.getByRole('row', { name: /old plan\.docx/ });
  await row.click();
  await expect(drawer.getByText('ann.lee deleted the file old plan.docx.')).toBeVisible();
  await expect(drawer.getByText('excel.exe')).toBeVisible();
  await expectAccessible(page, 'event details');
  await page.screenshot({ path: join(process.env.LEPIDE_E2E_DIR!, 'file-activity-detail.png') });
  await page.keyboard.press('Escape');
  await expect(drawer).toBeHidden();
  await row.focus();
  await page.keyboard.press('Enter');
  await expect(drawer).toBeVisible();
  await page.keyboard.press('Escape');
});
