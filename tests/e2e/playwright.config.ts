import { defineConfig } from '@playwright/test';

/** One server over a throwaway installation (setup.ts), Chrome only (06-QA-STRATEGY.md), tests one after another. */
export const port = Number(process.env.LEPIDE_E2E_PORT ?? 5443);

export default defineConfig({
  testDir: '.',
  testMatch: '*.spec.ts',
  globalSetup: './setup.ts',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 120_000,
  expect: { timeout: 10_000 },
  reporter: [['list'], ['junit', { outputFile: '../../artifacts/test-results/e2e.xml' }]],
  outputDir: '../../artifacts/e2e-results',
  use: {
    baseURL: `https://localhost:${port}`,
    // The development server's certificate is self-signed (D-M1-29).
    ignoreHTTPSErrors: true,
    browserName: 'chromium',
    viewport: { width: 1440, height: 900 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
});
