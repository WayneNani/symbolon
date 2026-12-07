import { defineConfig } from 'vitest/config';

/**
 * Tests of the extension (the build is scripts/build.mjs). jsdom with an https page URL, so that form targets
 * resolve against a real origin; the entry files that bind the browser APIs (every main.ts) are wiring only and are
 * checked in Chromium by the end-to-end test (e2e/, make extension-e2e), everything they call is tested here.
 */
export default defineConfig({
  // The tests read the shared golden file and vectors of the repository (core/, spec/).
  server: { fs: { allow: ['..'] } },
  test: {
    environment: 'jsdom',
    environmentOptions: { jsdom: { url: 'https://login.example.org/signin' } },
    include: ['src/**/*.test.ts'],
    pool: 'threads',
    maxWorkers: 4,
    restoreMocks: true,
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/**/*.test.ts', 'src/test/**', 'src/**/main.ts'],
      reporter: ['text', 'json-summary'],
      reportsDirectory: './coverage',
      thresholds: { statements: 100, lines: 100, functions: 100, branches: 95 },
    },
  },
});
