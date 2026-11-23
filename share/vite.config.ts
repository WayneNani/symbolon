import { defineConfig } from 'vitest/config';

/**
 * Build of the share-link recipient page (spec/08 §7). Library mode emits exactly one ES module, dist/share.js,
 * without hashes, chunks, inlined assets or a module-preload polyfill; build.sh adds share.css and index.html with
 * Subresource Integrity and prints the SHA-256 of the three files. No runtime dependency is bundled: the page uses
 * only the browser (WebCrypto, DOM, fetch).
 */
export default defineConfig({
  build: {
    target: 'es2023',
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    minify: true,
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    lib: {
      entry: 'src/main.ts',
      formats: ['es'],
      fileName: () => 'share.js',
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
});
