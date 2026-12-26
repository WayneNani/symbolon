// ESLint flat config of the browser extension. Besides the usual correctness rules it enforces the attack-surface
// rules of spec/14 BX-1 and BX-29: no raw HTML, no eval, no web storage (IndexedDB only for the pairing in
// background/main.ts), no navigation, no network and no clipboard.
import js from '@eslint/js';
import tseslint from 'typescript-eslint';

const rawHtml = [
  { selector: "MemberExpression[property.name=/^(innerHTML|outerHTML)$/]", message: 'No raw HTML: use textContent.' },
  {
    selector: "CallExpression[callee.property.name=/^(insertAdjacentHTML|createContextualFragment|write|writeln)$/]",
    message: 'No raw HTML sinks.',
  },
  { selector: "NewExpression[callee.name='Function']", message: 'No code generation at runtime.' },
];

const storage = [
  { name: 'localStorage', message: 'No web storage: the pairing lives in IndexedDB (background/main.ts), captures in storage.session.' },
  { name: 'sessionStorage', message: 'No web storage in the extension.' },
  { name: 'indexedDB', message: 'Only background/main.ts keeps the pairing in IndexedDB.' },
  { name: 'open', message: 'No navigation from the extension.' },
];
const network = [
  { name: 'fetch', message: 'No network: the extension talks only to the native host (spec/14 BX-1).' },
  { name: 'XMLHttpRequest', message: 'No network in the extension.' },
  { name: 'WebSocket', message: 'No network in the extension.' },
  { name: 'EventSource', message: 'No network in the extension.' },
];
const properties = [
  ...['localStorage', 'sessionStorage', 'indexedDB', 'open'].map((property) => ({
    object: 'window', property, message: 'Forbidden in the extension (storage or navigation).',
  })),
  { object: 'navigator', property: 'sendBeacon', message: 'No requests besides the one fetch.' },
  { object: 'document', property: 'cookie', message: 'No cookies.' },
  { object: 'location', property: 'assign', message: 'No navigation.' },
  { object: 'location', property: 'replace', message: 'No navigation.' },
];
const clipboard = { object: 'navigator', property: 'clipboard', message: 'No clipboard: the extension fills, it never copies.' };

export default tseslint.config(
  { ignores: ['dist', 'coverage', 'node_modules'] },
  // No `eslint-disable` comments: an exception needs a reviewed change of this file.
  { linterOptions: { noInlineConfig: true, reportUnusedDisableDirectives: 'error' } },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  {
    languageOptions: { parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname } },
    rules: {
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-script-url': 'error',
      'no-console': 'error',
      'no-restricted-syntax': ['error', ...rawHtml],
      'no-restricted-globals': ['error', ...storage, ...network],
      'no-restricted-properties': ['error', ...properties, clipboard],
      '@typescript-eslint/restrict-template-expressions': ['error', { allowNumber: true }],
    },
  },
  {
    files: ['src/background/main.ts'],
    rules: { 'no-restricted-globals': ['error', ...storage.filter((s) => s.name !== 'indexedDB'), ...network] },
  },
  {
    // Tests build their pages from the corpus as HTML.
    files: ['src/**/*.test.ts', 'src/test/**'],
    rules: {
      'no-restricted-syntax': 'off',
      '@typescript-eslint/no-non-null-assertion': 'off',
    },
  },
  {
    files: ['eslint.config.js', 'scripts/*.mjs', 'e2e/*.mjs'],
    ...tseslint.configs.disableTypeChecked,
  },
  {
    files: ['scripts/*.mjs'],
    languageOptions: { globals: { process: 'readonly', console: 'readonly', URL: 'readonly' } },
    rules: { 'no-console': 'off' },
  },
  {
    // The end-to-end tests (OI-133, make ui-e2e) are not part of the extension: they run Node in a container and drive
    // Chromium; the functions they pass to the page use its window.
    files: ['e2e/*.mjs'],
    languageOptions: { globals: { process: 'readonly', console: 'readonly', URL: 'readonly', window: 'readonly' } },
    rules: {
      'no-console': 'off',
      'no-restricted-globals': 'off',
      'no-restricted-properties': 'off',
      'no-restricted-syntax': 'off',
    },
  },
);
