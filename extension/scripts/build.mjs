// Builds the extension for each browser into dist/<browser>/ (spec/14 §7, docs/extension.md): three bundles without
// runtime dependencies (background as an ES module, the popup as an ES module, the content script as one classic
// script for scripting.executeScript), the popup page and the manifest from manifest.base.json plus the browser's
// part of manifest.browsers.json. With --zip it also writes dist/symbolon-<browser>.zip with fixed file times.
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { build } from 'vite';

const root = new URL('..', import.meta.url).pathname;
const out = join(root, 'dist');
const stage = join(out, 'bundle');
rmSync(out, { recursive: true, force: true });

const bundles = [
  { entry: 'src/background/main.ts', name: 'background', format: 'es' },
  { entry: 'src/popup/main.ts', name: 'popup', format: 'es' },
  { entry: 'src/content/main.ts', name: 'content', format: 'iife' },
];
for (const b of bundles) {
  await build({
    root,
    configFile: false,
    logLevel: 'warn',
    build: {
      target: 'es2023',
      outDir: stage,
      emptyOutDir: false,
      sourcemap: false,
      minify: true,
      assetsInlineLimit: 0,
      modulePreload: { polyfill: false },
      lib: { entry: join(root, b.entry), formats: [b.format], name: 'symbolon', fileName: () => `${b.name}.js` },
    },
  });
}

const base = JSON.parse(readFileSync(join(root, 'manifest.base.json'), 'utf8'));
const browsers = JSON.parse(readFileSync(join(root, 'manifest.browsers.json'), 'utf8'));
const zip = process.argv.includes('--zip');
for (const [browser, extra] of Object.entries(browsers)) {
  const dir = join(out, browser);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'manifest.json'), `${JSON.stringify({ ...base, ...extra }, null, 2)}\n`);
  for (const f of ['background.js', 'popup.js', 'content.js']) {
    copyFileSync(join(stage, f), join(dir, f));
  }
  for (const f of ['popup.html', 'popup.css']) {
    copyFileSync(join(root, 'src/popup', f), join(dir, f));
  }
  if (zip) {
    const files = ['manifest.json', 'background.js', 'content.js', 'popup.js', 'popup.html', 'popup.css'];
    for (const f of files) {
      utimesSync(join(dir, f), 315532800, 315532800);
    }
    // zip stores the file times in local time: TZ=UTC makes the archive the same in every time zone.
    execFileSync('zip', ['-X', '-q', join(out, `symbolon-${browser}.zip`), ...files], {
      cwd: dir,
      env: { ...process.env, TZ: 'UTC' },
    });
  }
}
rmSync(stage, { recursive: true, force: true });
console.log(`built ${Object.keys(browsers).join(', ')} into dist/`);
