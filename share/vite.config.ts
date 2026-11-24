import { defineConfig } from 'vitest/config';

/**
 * Build of the share-link recipient page (spec/08 §7) and, with `--mode request`, of the submitter page of request
 * links (spec/18 §8). Library mode emits exactly one ES module per page, dist/share.js or dist/request.js, without
 * hashes, chunks, inlined assets or a module-preload polyfill; build.sh adds the stylesheets and the HTML files with
 * Subresource Integrity and prints the SHA-256 of the six files. No runtime dependency is bundled: the pages use
 * only the browser (WebCrypto, DOM, fetch).
 */
export default defineConfig(({ mode }) => ({
  build: {
    target: 'es2023',
    outDir: 'dist',
    // The request page is built second, into the same directory.
    emptyOutDir: mode !== 'request',
    sourcemap: false,
    minify: true,
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    lib: {
      entry: mode === 'request' ? 'src/request-main.ts' : 'src/main.ts',
      formats: ['es'],
      fileName: () => (mode === 'request' ? 'request.js' : 'share.js'),
    },
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.ts'],
    // Keep the workstation responsive: a small thread pool (docs/engineering.md, "Local resource limits").
    pool: 'threads',
    maxWorkers: 4,
    restoreMocks: true,
    // PBKDF2 with 600 000 iterations runs a few times per test file.
    testTimeout: 20000,
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/**/*.test.ts', 'src/test/**'],
      reporter: ['text', 'json-summary'],
      reportsDirectory: './coverage',
      thresholds: {
        statements: 100,
        lines: 100,
        functions: 100,
        branches: 95,
      },
    },
  },
}));
