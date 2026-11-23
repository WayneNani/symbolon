// ESLint flat config. Besides the usual correctness rules it enforces the attack-surface rules of README.md:
// no raw HTML, no eval, no network or storage APIs and no direct clipboard access in the UI.
import js from '@eslint/js';
import reactHooks from 'eslint-plugin-react-hooks';
import tseslint from 'typescript-eslint';

const rawHtml = [
  {
    selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
    message: 'No raw HTML: render text through React.',
  },
  {
    selector: "MemberExpression[property.name=/^(innerHTML|outerHTML)$/]",
    message: 'No raw HTML: innerHTML/outerHTML are forbidden.',
  },
  {
    selector: "CallExpression[callee.property.name=/^(insertAdjacentHTML|createContextualFragment|write|writeln)$/]",
    message: 'No raw HTML sinks.',
  },
  {
    selector: "NewExpression[callee.name='Function']",
    message: 'No code generation at runtime.',
  },
];

const forbiddenGlobals = [
  { name: 'fetch', message: 'The UI never talks to the network; go through VaultBackend.' },
  { name: 'XMLHttpRequest', message: 'The UI never talks to the network; go through VaultBackend.' },
  { name: 'WebSocket', message: 'The UI never talks to the network; go through VaultBackend.' },
  { name: 'EventSource', message: 'The UI never talks to the network; go through VaultBackend.' },
  { name: 'localStorage', message: 'No browser storage: secrets and state live in the backend.' },
  { name: 'sessionStorage', message: 'No browser storage: secrets and state live in the backend.' },
  { name: 'indexedDB', message: 'No browser storage: secrets and state live in the backend.' },
  { name: 'open', message: 'No navigation from the UI; URLs open through VaultBackend.openUrl.' },
];

const forbiddenProperties = [
  ...['localStorage', 'sessionStorage', 'indexedDB', 'fetch', 'open'].map((property) => ({
    object: 'window',
    property,
    message: 'Forbidden in the UI (network, storage or navigation); go through VaultBackend.',
  })),
  { object: 'navigator', property: 'clipboard', message: 'Copy goes through VaultBackend (clipboard clearing).' },
  { object: 'navigator', property: 'sendBeacon', message: 'The UI never talks to the network.' },
  { object: 'document', property: 'cookie', message: 'No cookies.' },
  { object: 'location', property: 'assign', message: 'No navigation from the UI.' },
  { object: 'location', property: 'replace', message: 'No navigation from the UI.' },
];

export default tseslint.config(
  { ignores: ['dist', 'dist-desktop', 'coverage', 'node_modules'] },
  // No `eslint-disable` comments: an exception to these rules needs a change of this file in review.
  { linterOptions: { noInlineConfig: true, reportUnusedDisableDirectives: 'error' } },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  reactHooks.configs.flat['recommended-latest'],
  {
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-script-url': 'error',
      'no-console': 'error',
      'no-restricted-syntax': ['error', ...rawHtml],
      'no-restricted-globals': ['error', ...forbiddenGlobals],
      'no-restricted-properties': ['error', ...forbiddenProperties],
      '@typescript-eslint/restrict-template-expressions': ['error', { allowNumber: true }],
    },
  },
  {
    files: ['**/*.test.{ts,tsx}', 'src/test/**'],
    rules: {
      // Tests assert that nothing was written to browser storage.
      'no-restricted-globals': 'off',
      '@typescript-eslint/no-non-null-assertion': 'off',
    },
  },
  {
    files: ['eslint.config.js'],
    ...tseslint.configs.disableTypeChecked,
  },
);
