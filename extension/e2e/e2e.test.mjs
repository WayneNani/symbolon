// End-to-end test of the extension in a real Chromium (OI-133, docs/extension.md "Ende-zu-Ende-Test"): the unpacked
// extension of dist/chromium with its pinned id, the native-messaging host symbolon-nm installed for a throwaway
// profile by "symbolon-nm install", and the app logic of internal/vaultapp on the memserver (the test
// binary's TestBrowserE2E, driven over stdin and stdout). The popup is opened as by the toolbar button
// (Extensions.triggerAction, which also grants activeTab) and driven through a second CDP connection, because
// Playwright does not attach to extension popups itself. Every wait is on an event or on the DOM, never on time.
// Run by extension/e2e/run.sh inside the container of make extension-e2e.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, readFileSync, watch, writeFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { Backend, env } from './backend.mjs';

/** Pull requests and pushes run the short form, the nightly and a local run everything (Makefile). */
const short = ['pull_request', 'push'].includes(process.env.GITHUB_EVENT_NAME);

const extension = env('E2E_EXTENSION'); // extension/dist/chromium, with the permission for the test site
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

/** The app: the vaultapp test binary; the commands are answered in order and echo their op. */
class App extends Backend {
  constructor(origin) {
    super(appBinary, 'TestBrowserE2E', { SYMBOLON_BROWSER_E2E_SOCKET: socket, SYMBOLON_BROWSER_E2E_ORIGIN: origin });
  }

  /** Sends a command and returns its answer; an answer with an error fails. */
  async call(op, args = {}) {
    const answer = this.next((m) => m.op === op);
    this.send({ op, ...args });
    const a = await answer;
    assert.equal(a.error, undefined, `${op}: ${a.error}`);
    return a;
  }

  dialog(open) {
    return this.next((m) => m.op === 'dialog' && m.open === open);
  }
}

/** A host from before `wake`, with a locked app behind it: it answers hello and ends at a message it does not know. */
const oldHost = `#!${process.execPath}
let got = Buffer.alloc(0);
process.stdin.on('data', (d) => {
  got = Buffer.concat([got, d]);
  if (got.length < 4 || got.length < 4 + got.readUInt32LE(0)) return;
  if (JSON.parse(got.subarray(4)).t !== 'hello') process.exit(1);
  const answer = Buffer.from('{"t":"error","code":"locked"}');
  const size = Buffer.alloc(4);
  size.writeUInt32LE(answer.length);
  process.stdout.write(Buffer.concat([size, answer]));
  got = Buffer.alloc(0);
});
`;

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
  const { site, spki } = await app.next((m) => m.op === 'ready');

  const context = await chromium.launchPersistentContext(profile, {
    channel: 'chromium', // the full browser in the new headless mode, which loads extensions
    headless: true,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`, '--remote-debugging-port=0',
      `--ignore-certificate-errors-spki-list=${spki}`],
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

    /** Clicks a button of the passkey page, lets the user answer in the app and returns what the page shows then. */
    async function passkey(op, ...answers) {
      await page.click(`#${op}`);
      for (const [kind, answer] of answers) {
        await app.call('passkey', { kind, answer });
      }
      return shown();
    }
    async function shown() {
      await page.locator('#out:not(:empty)').waitFor();
      return page.locator('#out').textContent();
    }
    /** Opens the passkey page with a security key that the browser finds; it is gone when the page changes its site. */
    async function openWithKey() {
      await page.goto(site);
      const keys = await context.newCDPSession(page);
      await keys.send('WebAuthn.enable');
      await keys.send('WebAuthn.addVirtualAuthenticator', {
        options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
      });
    }
    const scripted = (frame) => frame.evaluate(() => Symbol.for('symbolon.passkey') in window.CredentialsContainer.prototype);

    await t.test('a passkey request goes on in the browser when the app does not answer it', async () => {
      await openWithKey();
      assert.equal(await passkey('create', ['create', 'elsewhere']), 'verified cross-platform');
      assert.equal(await passkey('get'), 'verified cross-platform'); // the vault has none
    });

    await t.test('a passkey is made in the app and signs in', async () => {
      assert.equal(await passkey('create', ['create', 'confirm']), 'verified platform');
      assert.equal(await passkey('get', ['sign-in', 'confirm']), 'verified platform');
      await app.call('passkey', { kind: '' });
    });

    await t.test('the passkey script runs only on the host with the permission', async () => {
      assert.equal(await scripted(page), true);
      await page.goto(site.replace('login.', 'other.'));
      assert.equal(await scripted(page), false);
    });

    await t.test('passkeys: refusing, the signal, the lock and frames', { skip: short }, async () => {
      await page.goto(site);
      assert.equal(await passkey('get', ['sign-in', 'cancelled']), 'NotAllowedError');
      await page.click('#get');
      await app.call('passkey', { kind: 'sign-in' });
      await page.click('#abort');
      assert.equal(await shown(), 'AbortError');
      await app.call('passkey', { kind: 'orphan' }); // the app says that the page gave up
      // The tab closes: so does the question.
      const tab = await context.newPage();
      await tab.goto(site);
      await tab.click('#get');
      await app.call('passkey', { kind: 'sign-in' });
      await tab.close();
      await app.call('passkey', { kind: 'orphan' });
      // Locked: the app asks for the unlock and goes on after it.
      await app.call('lock');
      await page.click('#get');
      await app.call('passkey', { kind: 'unlock' });
      await app.call('unlock');
      await app.call('passkey', { kind: 'sign-in', answer: 'confirm' });
      assert.equal(await shown(), 'verified platform');
      await page.goto(`${site}/framed`);
      assert.deepEqual(await Promise.all(page.frames().map(scripted)), [true, false]);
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

    await t.test('passkeys: the browser goes on beside a stranger, an old host and without one', { skip: short }, async () => {
      await openWithKey();
      assert.equal(await passkey('create'), 'verified cross-platform'); // the impostor of the test before
      const manifest = join(profile, 'NativeMessagingHosts', 'space.symbolon.nm.json');
      const host = JSON.parse(readFileSync(manifest, 'utf8'));
      const old = join(process.cwd(), 'old-host.mjs');
      writeFileSync(old, oldHost);
      chmodSync(old, 0o755);
      for (const path of [old, '/nowhere/symbolon-nm']) {
        writeFileSync(manifest, JSON.stringify({ ...host, path }));
        assert.equal(await passkey('get'), 'verified cross-platform');
      }
    });
  } finally {
    await context.close();
    server.close();
    assert.equal(await app.stop(), 0);
  }
});
