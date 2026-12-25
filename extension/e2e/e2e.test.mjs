// End-to-end test of the extension in a real Chromium (OI-133, docs/extension.md "Ende-zu-Ende-Test"): the unpacked
// extension of dist/chromium with its pinned id, the native-messaging host symbolon-nm installed for a throwaway
// profile by scripts/install-native-host.sh, and the app logic of internal/vaultapp on the memserver (the test
// binary's TestBrowserE2E, driven over stdin and stdout). The popup is opened as by the toolbar button
// (Extensions.triggerAction, which also grants activeTab) and driven through a second CDP connection, because
// Playwright does not attach to extension popups itself. Every wait is on an event or on the DOM, never on time.
// Run by extension/e2e/run.sh inside the container of make extension-e2e.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync, watch } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { chromium } from 'playwright-core';

function env(name) {
  const v = process.env[name];
  if (v === undefined || v === '') {
    throw new Error(`${name} is not set`);
  }
  return v;
}

const extension = env('E2E_EXTENSION'); // extension/dist/chromium
const appBinary = env('E2E_APP'); // the test binary of internal/vaultapp
const profile = env('E2E_PROFILE'); // the user data dir; its NativeMessagingHosts holds the host manifest
const socket = env('E2E_SOCKET'); // $XDG_RUNTIME_DIR/symbolon/browser.sock, where symbolon-nm looks
const loginPage = env('E2E_PAGE'); // extension/src/content/corpus/simple.html
const extensionID = 'mpanpliepjglkolancbemoohelmlmlgp'; // pinned by the key in manifest.browsers.json

/**
 * Serves the login page of the corpus on 127.0.0.1 at a free port; under /sandboxed with `Content-Security-Policy:
 * sandbox allow-scripts`, which gives the document an opaque origin although its URL names the site (BX-21).
 */
async function servePage() {
  const html = await readFile(loginPage);
  const server = createServer((req, res) => {
    const headers = { 'content-type': 'text/html; charset=utf-8' };
    if (req.url === '/sandboxed') {
      headers['content-security-policy'] = 'sandbox allow-scripts';
    }
    res.writeHead(200, headers);
    res.end(html);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { server, port: server.address().port };
}

/** The app: the vaultapp test binary, one JSON object per line in both directions. */
class App {
  constructor(origin) {
    this.messages = [];
    this.waiters = [];
    this.proc = spawn(appBinary, ['-test.run', '^TestBrowserE2E$', '-test.count', '1'], {
      env: { ...process.env, SYMBOLON_BROWSER_E2E_SOCKET: socket, SYMBOLON_BROWSER_E2E_ORIGIN: origin },
      stdio: ['pipe', 'pipe', 'inherit'],
    });
    this.exited = new Promise((resolve) => this.proc.on('exit', resolve));
    void this.exited.then((code) => {
      for (const w of this.waiters.splice(0)) {
        w.reject(new Error(`app exited (${code})`));
      }
    });
    createInterface({ input: this.proc.stdout }).on('line', (line) => {
      if (!line.startsWith('{')) {
        process.stderr.write(`app: ${line}\n`); // go test's own output (PASS, a failure)
        return;
      }
      this.messages.push(JSON.parse(line));
      this.flush();
    });
  }

  flush() {
    for (const w of [...this.waiters]) {
      const i = this.messages.findIndex(w.match);
      if (i >= 0) {
        this.waiters.splice(this.waiters.indexOf(w), 1);
        w.resolve(this.messages.splice(i, 1)[0]);
      }
    }
  }

  /** The next message that matches (taken from the queue). */
  next(match) {
    return new Promise((resolve, reject) => {
      this.waiters.push({ match, resolve, reject });
      this.flush();
    });
  }

  /** Sends a command and returns its answer; an answer with an error fails. */
  async call(op, args = {}) {
    const answer = this.next((m) => m.op === op);
    this.proc.stdin.write(`${JSON.stringify({ op, ...args })}\n`);
    const a = await answer;
    assert.equal(a.error, undefined, `${op}: ${a.error}`);
    return a;
  }

  dialog(open) {
    return this.next((m) => m.op === 'dialog' && m.open === open);
  }

  async stop() {
    this.proc.stdin.end();
    return this.exited;
  }
}

/** The port of the remote debugging server (--remote-debugging-port=0 writes it into the profile). */
async function devtoolsPort() {
  const file = join(profile, 'DevToolsActivePort');
  const read = () => {
    try {
      return Number(readFileSync(file, 'utf8').split('\n')[0]);
    } catch {
      return null;
    }
  };
  const w = watch(profile);
  try {
    let port = read();
    while (port === null || port === 0) {
      await new Promise((resolve) => w.once('change', resolve));
      port = read();
    }
    return port;
  } finally {
    w.close();
  }
}

test('extension, host and app in Chromium', async (t) => {
  const { server, port } = await servePage();
  const origin = `http://127.0.0.1:${port}`;
  const app = new App(origin);
  await app.next((m) => m.op === 'ready');

  const context = await chromium.launchPersistentContext(profile, {
    channel: 'chromium', // the full browser in the new headless mode, which loads extensions
    headless: true,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`, '--remote-debugging-port=0'],
  });
  const browser = context.browser();
  assert.ok(browser !== null);
  const cdp = await browser.newBrowserCDPSession();
  const endpoint = `http://127.0.0.1:${await devtoolsPort()}`;
  const page = context.pages()[0] ?? (await context.newPage());
  const popupURL = `chrome-extension://${extensionID}/popup.html`;
  await cdp.send('Target.setDiscoverTargets', { discover: true, filter: [{}] });

  /** The popup's target once it is a page with its URL (it starts as a target of type "other"). */
  function popupTarget() {
    return new Promise((resolve) => {
      const seen = (e) => {
        if (e.targetInfo.type === 'page' && e.targetInfo.url === popupURL) {
          cdp.off('Target.targetCreated', seen);
          cdp.off('Target.targetInfoChanged', seen);
          resolve(e.targetInfo);
        }
      };
      cdp.on('Target.targetCreated', seen);
      cdp.on('Target.targetInfoChanged', seen);
    });
  }

  /**
   * Opens the popup for the tab as the toolbar button does and waits until it shows its state. Playwright attaches
   * only to targets that are pages when they appear, so a fresh CDP connection picks up the popup; closing the
   * popup closes that connection.
   */
  let current = null;
  async function openPopup() {
    if (current !== null && !current.isClosed()) {
      await current.close(); // left open by a failed step: the button would close it instead
    }
    const { targetInfos } = await cdp.send('Target.getTargets', { filter: [{ type: 'tab' }] });
    const tab = targetInfos.find((i) => i.url === page.url());
    assert.ok(tab !== undefined, `no tab for ${page.url()}`);
    const target = popupTarget();
    await cdp.send('Extensions.triggerAction', { id: extensionID, targetId: tab.targetId });
    await target;
    const observer = await chromium.connectOverCDP(endpoint);
    const popup = observer.contexts()[0].pages().find((p) => p.url() === popupURL);
    assert.ok(popup !== undefined, 'popup not attached');
    popup.on('close', () => void observer.close());
    current = popup;
    await popup.locator('.top .tag').waitFor(); // the popup renders its whole state at once
    return popup;
  }

  async function fields() {
    return { username: await page.inputValue('#u'), password: await page.inputValue('#p') };
  }

  const empty = { username: '', password: '' };

  try {
    await page.goto(`${origin}/login`);

    await t.test('pairing with both codes: the extension talks to the app through the host', async () => {
      let popup = await openPopup();
      assert.equal(await popup.locator('.tag').textContent(), 'nicht gekoppelt');
      const dialog = app.dialog(true);
      await popup.getByRole('button', { name: 'Mit der Desktop-App koppeln' }).click();
      const codeE = (await popup.getByTestId('code-e').textContent()).replace(/\s/g, '');
      assert.match(codeE, /^\d{8}$/);
      await dialog;
      await popup.close(); // as Firefox does when the user changes to the app
      const closed = app.dialog(false);
      const { code: codeA } = await app.call('answer', { code: codeE });
      assert.match(codeA, /^\d{6}$/);
      await closed;
      popup = await openPopup();
      assert.equal((await popup.getByTestId('code-e').textContent()).replace(/\s/g, ''), codeE);
      await popup.locator('#code-a').fill(codeA);
      await popup.getByRole('button', { name: 'Kopplung abschließen' }).click();
      await popup.getByText('Gekoppelt.').waitFor();
      await popup.locator('.tag', { hasText: 'entsperrt' }).waitFor();
      assert.equal((await app.call('extensions')).count, 1);
      await popup.close();
    });

    await t.test('fill on the matching origin', async () => {
      const popup = await openPopup();
      assert.equal(await popup.locator('.tag').textContent(), 'entsperrt');
      const rows = popup.locator('li.row');
      assert.equal(await rows.count(), 1); // the login of another origin is not offered
      assert.equal(await rows.locator('.t').textContent(), 'E2E-Anmeldung');
      assert.equal(await rows.locator('.s').textContent(), 'e2e-user');
      const closed = popup.waitForEvent('close'); // the popup closes after a fill
      await popup.getByRole('button', { name: 'Ausfüllen: E2E-Anmeldung' }).click();
      await closed;
      assert.deepEqual(await fields(), { username: 'e2e-user', password: 'e2e-pass-7Rq!' });
    });

    await t.test('another origin gets nothing', async () => {
      await page.goto(`http://localhost:${port}/login`);
      const popup = await openPopup();
      assert.equal(await popup.locator('.tag').textContent(), 'entsperrt');
      assert.equal(await popup.getByText('Keine passende Anmeldung im Tresor.').count(), 1);
      assert.equal(await popup.locator('li.row').count(), 0);
      assert.match(await popup.locator('.site').first().textContent(), /^\S+localhost · 0 passende Einträge$/);
      await popup.close();
      assert.deepEqual(await fields(), empty);
    });

    await t.test('a sandboxed document of the same site gets nothing', async () => {
      await page.goto(`${origin}/sandboxed`);
      assert.equal(await page.evaluate(() => globalThis.origin), 'null');
      const popup = await openPopup();
      assert.equal(await popup.locator('.tag').textContent(), 'entsperrt');
      assert.equal(await popup.locator('li.row').count(), 1); // the tab's URL names the site
      assert.equal(await popup.getByText('Hier wird nicht ausgefüllt', { exact: false }).count(), 1);
      assert.equal(await popup.getByRole('button', { name: 'Ausfüllen: E2E-Anmeldung' }).isDisabled(), true);
      await popup.close();
      assert.deepEqual(await fields(), empty);
    });

    await t.test('a locked vault gives nothing', async () => {
      await page.goto(`${origin}/login`);
      await app.call('lock');
      let popup = await openPopup();
      assert.equal(await popup.locator('.tag').textContent(), 'gesperrt');
      assert.equal(await popup.getByText('Symbolon ist gesperrt.', { exact: false }).count(), 1);
      assert.equal(await popup.locator('li.row').count(), 0);
      await popup.close();
      assert.deepEqual(await fields(), empty);
      // Unlocked again, the same page gets its login: the lock was the reason.
      await app.call('unlock');
      popup = await openPopup();
      assert.equal(await popup.locator('.tag').textContent(), 'entsperrt');
      assert.equal(await popup.locator('li.row').count(), 1);
      await popup.close();
    });

    await t.test('the extension rejects an app it did not pair with', async () => {
      await app.call('impostor');
      const popup = await openPopup();
      assert.equal(await popup.locator('.tag').textContent(), 'Fehler');
      assert.equal(await popup.getByText('Die Verbindung zur Desktop-App ist gestört.', { exact: false }).count(), 1);
      assert.equal(await popup.locator('li.row').count(), 0);
      assert.equal(await popup.getByText('Gefälscht').count(), 0);
      await popup.close();
      assert.deepEqual(await fields(), empty);
    });
  } finally {
    await context.close();
    server.close();
    assert.equal(await app.stop(), 0);
  }
});
