// ESLint flat config of the share-link recipient page and the request-link submitter page. Besides the usual
// correctness rules it enforces the attack-surface rules of spec/08 SL-19 and spec/18 RL-19: no raw HTML, no eval,
// no storage, no navigation, and network access only in the entry points (src/main.ts, src/request-main.ts) and
// clipboard access only in src/main.ts, which hand them to the pages as dependencies.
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
  { name: 'localStorage', message: 'No browser storage on the share page.' },
  { name: 'sessionStorage', message: 'No browser storage on the share page.' },
  { name: 'indexedDB', message: 'No browser storage on the share page.' },
  { name: 'open', message: 'No navigation from the share page.' },
];
const network = [
  { name: 'fetch', message: 'Only src/main.ts may use fetch; the page gets it as a dependency.' },
  { name: 'XMLHttpRequest', message: 'The page makes exactly one request, through Deps.fetch.' },
  { name: 'WebSocket', message: 'The page makes exactly one request, through Deps.fetch.' },
  { name: 'EventSource', message: 'The page makes exactly one request, through Deps.fetch.' },
];
const properties = [
  ...['localStorage', 'sessionStorage', 'indexedDB', 'open'].map((property) => ({
    object: 'window', property, message: 'Forbidden on the share page (storage or navigation).',
  })),
  { object: 'navigator', property: 'sendBeacon', message: 'No requests besides the one fetch.' },
  { object: 'document', property: 'cookie', message: 'No cookies.' },
  { object: 'location', property: 'assign', message: 'No navigation.' },
  { object: 'location', property: 'replace', message: 'No navigation.' },
];
const clipboard = { object: 'navigator', property: 'clipboard', message: 'Only src/main.ts touches the clipboard.' };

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
    files: ['src/main.ts'],
    rules: {
      'no-restricted-globals': ['error', ...storage],
      'no-restricted-properties': ['error', ...properties],
    },
  },
  {
    files: ['src/request-main.ts'],
    rules: {
      'no-restricted-globals': ['error', ...storage],
      'no-restricted-properties': ['error', ...properties, clipboard],
    },
  },
  {
    files: ['src/**/*.test.ts'],
    rules: {
      'no-restricted-globals': ['error', ...storage],
      '@typescript-eslint/no-non-null-assertion': 'off',
    },
  },
  {
    files: ['eslint.config.js', 'scripts/*.mjs'],
    ...tseslint.configs.disableTypeChecked,
  },
  {
    files: ['scripts/*.mjs'],
    languageOptions: { globals: { process: 'readonly', console: 'readonly' } },
  },
);
