import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// The production build is served by Lepide.Server from its wwwroot folder.
export default defineConfig({
  plugins: [react()],
  build: { outDir: '../server/Lepide.Server/wwwroot', emptyOutDir: true },
  server: { proxy: { '/api': { target: 'https://localhost:5001', secure: false } } },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test-setup.ts'],
    include: ['src/**/*.test.{ts,tsx}', 'scripts/**/*.test.ts'],
  },
});
