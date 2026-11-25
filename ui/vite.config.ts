import tailwindcss from '@tailwindcss/vite';
import type { Plugin } from 'vite';
import { defineConfig } from 'vitest/config';

/**
 * Content Security Policy of the built UI (see README.md, "Content Security Policy"). The build injects it as a
 * <meta> tag so that every host (Wails webview, extension page, `vite preview`) enforces it; hosts that can send
 * headers send the same policy plus `frame-ancestors 'none'` (not allowed in <meta>).
 */
export const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' blob:",
  "font-src 'self'",
  "connect-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-src 'none'",
  "worker-src 'none'",
  "manifest-src 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
].join('; ');

const CHARSET = '<meta charset="utf-8" />';

/**
 * Injects the CSP <meta> tag right after the charset (before any script) during `vite build` only; the dev server
 * needs inline styles for hot reloading.
 */
function cspMeta(): Plugin {
  return {
    name: 'symbolon-csp-meta',
    apply: 'build',
    transformIndexHtml(html) {
      if (!html.includes(CHARSET)) {
        throw new Error('index.html: charset meta tag not found');
      }
      return html.replace(CHARSET, `${CHARSET}\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`);
    },
  };
}

// `vite build --mode desktop` builds the desktop app's entry (desktop.html, src/entries/desktop.tsx) into
// dist-desktop; make desktop embeds it into the Go binary as index.html.
export default defineConfig(({ mode }) => ({
  plugins: [tailwindcss(), cspMeta()],
  build: {
    target: 'es2023',
    outDir: mode === 'desktop' ? 'dist-desktop' : 'dist',
    // No inline assets (data: URIs) and no injected module-preload polyfill: everything is a file from 'self'.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    cssCodeSplit: false,
    sourcemap: false,
    rolldownOptions: {
      input: mode === 'desktop' ? 'desktop.html' : 'index.html',
      onLog(level, log, handler) {
        // Radix ships "use client" directives for server components; irrelevant in a client-only bundle.
        if (log.code === 'MODULE_LEVEL_DIRECTIVE') {
          return;
        }
        handler(level, log);
      },
    },
  },
  server: { host: '127.0.0.1', port: 5173, strictPort: true },
  preview: { host: '127.0.0.1', port: 4173, strictPort: true },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    // Keep the workstation responsive: a small thread pool (docs/engineering.md, "Local resource limits").
    pool: 'threads',
    maxWorkers: 4,
    // The axe checks run several seconds under coverage on a busy machine or a shared CI runner (default 5 s).
    testTimeout: 15_000,
    restoreMocks: true,
    coverage: {
      provider: 'v8',
      include: ['src/**/*.{ts,tsx}'],
      exclude: ['src/**/*.test.{ts,tsx}', 'src/test/**'],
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
