// Mutation tests of the TypeScript packages with Stryker (scripts/stryker.sh, docs/engineering.md "TypeScript").
// The script copies one package and the vectors its tests read to out/stryker/<package> and starts Stryker there, so
// inPlace changes only the copy. Vitest is the package's own (the runner resolves it from the working directory).
import { fileURLToPath } from 'node:url';

const all = ['src/**/*.{ts,tsx}'];

// `break` is the gate: the score of the last full run, rounded down (docs/mutation-equivalents.md, "TypeScript").
const packages = {
  extension: { break: 95, mutate: [...all, '!src/popup/text.ts'] },
  share: { break: 94, mutate: all },
  // The logic, the bridge to Go and the screens that show secrets or take an approval. The whole package has about
  // 12 600 mutants, a third of them in the test double of the backend (fake*.ts), and its tests are slow.
  ui: {
    break: 91,
    ignorers: ['tables'],
    mutate: [
      'src/lib/*.{ts,tsx}',
      'src/i18n/index.tsx',
      'src/backend/{wails*,schema,types,context}.{ts,tsx}',
      'src/components/{SiteIcon,confirm}.tsx',
      `src/screens/{${[
        'ItemDetail', 'ItemEditor', 'LockScreen', 'AgentApprovalDialog', 'SshConfirmDialog', 'BrowserPairDialog', 'DeviceConfirmCard',
        'ContactsView', 'WaitingVaultsView', 'AlertsView',
      ].join(',')}}.tsx`,
    ],
  },
};

const name = process.env.STRYKER_PACKAGE ?? '';
const pkg = Object.hasOwn(packages, name) ? packages[name] : undefined;
if (pkg === undefined) {
  throw new Error(`STRYKER_PACKAGE must be one of ${Object.keys(packages).join(', ')}`);
}

export default {
  testRunner: 'vitest',
  plugins: [fileURLToPath(import.meta.resolve('@stryker-mutator/vitest-runner')), fileURLToPath(new URL('ignorers.mjs', import.meta.url))],
  ignorers: ['styles', ...(pkg.ignorers ?? [])],
  inPlace: true,
  concurrency: Number(process.env.STRYKER_JOBS ?? '4'),
  mutate: [...pkg.mutate, '!src/**/*.test.{ts,tsx}', '!src/test/**', '!src/**/*.d.ts', '!src/**/main.{ts,tsx}'],
  thresholds: { high: 95, low: 90, break: pkg.break },
  timeoutMS: 10_000,
  reporters: ['progress-append-only', 'clear-text', 'json', 'html'],
  clearTextReporter: { logTests: false, allowColor: false, allowEmojis: false, reportTests: false },
  jsonReporter: { fileName: 'reports/mutation.json' },
  htmlReporter: { fileName: 'reports/mutation.html' },
  allowConsoleColors: false,
};
