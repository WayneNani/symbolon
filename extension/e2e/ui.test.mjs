// End-to-end test of the user interface (docs/desktop.md "Ende-zu-Ende-Test"): the desktop app's built UI in Chromium
// on the real app logic, API server and Postgres. The Go side is TestUI of server/internal/e2e; this file stands in
// for Wails: it serves the bundle, installs the bindings (window.go, window.runtime) and passes every call on. Not
// covered: the native window (tools/desktop/smoke.sh starts it). Every wait is on the page, never on time.
// Run by make ui-e2e inside the Playwright container.
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { extname, join } from 'node:path';
import { chromium } from 'playwright-core';
import { Backend, env } from './backend.mjs';

const bundle = env('E2E_UI'); // ui/dist-desktop
const origin = 'http://wails.localhost';
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css' };
const methods = JSON.parse(await readFile(new URL('../../ui/src/backend/desktop-methods.json', import.meta.url)));

let browser;
let host;
let server; // the API server's URL
let calls = 0;
const pages = new Map();
const problems = []; // errors in the pages, also violations of the CSP

/** Sends an operation to the Go side and returns its answer ({ value } or { error }). */
function ask(op, message) {
  const id = ++calls;
  const answer = host.next((m) => m.id === id);
  host.send({ id, op, ...message });
  return answer;
}

/** An operation besides the UI: the operator, the network, the other devices. */
async function act(op, ...args) {
  const { value, error } = await ask(op, { args });
  assert.equal(error, undefined, `${op}: ${error}`);
  return value;
}

/** What Wails installs in the page before the UI runs. */
function wails(names) {
  const listeners = new Map();
  const bind = (method) => async (...args) => {
    const { value, error } = await window.uiCall(method, args);
    if (error !== undefined) {
      throw new Error(error);
    }
    return value ?? null;
  };
  window.go = { vaultapp: { Bindings: Object.fromEntries(names.map((name) => [name, bind(name)])) } };
  window.runtime = {
    EventsOn(name, callback) {
      const of = listeners.get(name) ?? listeners.set(name, new Set()).get(name);
      of.add(callback);
      return () => of.delete(callback);
    },
  };
  window.uiEmit = (name, data) => listeners.get(name)?.forEach((callback) => callback(data));
}

/** Starts an installation of the app and opens its window; a name used before is that installation started again. */
async function open(app) {
  await pages.get(app)?.context().close();
  assert.equal((await ask('start', { app })).error, undefined);
  const context = await browser.newContext({ locale: 'de-DE', viewport: { width: 1100, height: 720 } });
  context.setDefaultTimeout(15_000);
  const page = await context.newPage();
  page.on('pageerror', (e) => problems.push(`${app}: ${e}`));
  page.on('console', (m) => m.type() === 'error' && problems.push(`${app}: ${m.text()}`));
  await context.route('**/*', async (route) => {
    const { pathname } = new URL(route.request().url());
    const file = pathname === '/' ? '/desktop.html' : pathname;
    await route.fulfill({ body: await readFile(join(bundle, file)), contentType: types[extname(file)] });
  });
  await page.exposeFunction('uiCall', (method, args) => ask('call', { app, method, args }));
  await page.addInitScript(wails, methods);
  await page.goto(`${origin}/`);
  pages.set(app, page);
  return page;
}

/** Subtests that build on each other: after a failure, which shows what the pages say, the rest is skipped. */
function steps(t) {
  let failed = false;
  return (name, run) =>
    t.test(name, async (step) => {
      if (failed) {
        step.skip('a step before failed');
        return;
      }
      try {
        await run();
      } catch (e) {
        failed = true;
        for (const [app, page] of pages) {
          console.error(`--- ${app}\n${await page.locator('body').ariaSnapshot()}`);
        }
        throw e;
      }
    });
}

const button = (scope, name) => scope.getByRole('button', { name, exact: true });
const shows = (scope, text) => scope.getByText(text).first().waitFor();

async function enter(page, mode, handle, device) {
  await button(page, mode).click();
  await page.getByLabel('Server', { exact: true }).fill(server);
  await page.getByLabel('Konto', { exact: true }).fill(handle);
  await page.getByLabel('Name dieses Geräts').fill(device);
}

/** Fills in a new login and saves; returns the editor. */
async function submitLogin(page, title, password) {
  await button(page, 'Neuer Eintrag').first().click();
  const editor = page.getByRole('dialog', { name: 'Neuer Eintrag' });
  await editor.getByLabel('Titel').fill(title);
  await editor.getByLabel('Passwort', { exact: true }).fill(password);
  await button(editor, 'Speichern').click();
  return editor;
}

async function createLogin(page, title, password) {
  await submitLogin(page, title, password);
  await page.getByRole('heading', { name: title }).waitFor();
}

const entry = (page, title) => page.getByRole('list').getByRole('button', { name: title });

async function reveals(page, title, password) {
  await entry(page, title).click();
  await button(page, 'Passwort zeigen').click();
  await page.getByText(password, { exact: true }).waitFor();
}

const sync = (page) => button(page, 'Jetzt synchronisieren').click();

before(async () => {
  host = new Backend(env('E2E_HOST'), 'TestUI', { SYMBOLON_UI_E2E: '1' }, (m) => {
    if (m.event === 'symbolon:lock') {
      void pages.get(m.app)?.evaluate(([name, data]) => window.uiEmit(name, data), [m.event, m.data]).catch(() => {});
      return true;
    }
    return false;
  });
  server = (await host.next((m) => m.event === 'ready')).data;
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  assert.equal(await host.stop(), 0);
});

test('an account created in the app', async (t) => {
  const step = steps(t);
  const laptop = await open('laptop');
  let codes;

  /** From the form to the typed-back code. */
  async function create(invite) {
    await enter(laptop, 'Neues Konto', 'alice', 'Laptop');
    await laptop.getByLabel('Einladungstoken').fill(invite);
    await button(laptop, 'Weiter zu den Codes').click();
    await button(laptop, 'Ich habe sie notiert').waitFor(); // the sheet renders at once
    codes = await laptop.getByRole('list', { name: 'Codes' }).getByRole('listitem').allTextContents();
    assert.equal(codes.length, 8);
    await button(laptop, 'Ich habe sie notiert').click();
    await laptop.getByLabel('Tippe einen der Codes ein').fill(codes[0]);
    await button(laptop, 'Codes speichern').click();
  }

  await step('a wrong invite creates nothing', async () => {
    await create('falsch');
    await laptop.getByRole('alert').waitFor();
    await button(laptop, 'Weiter zu den Codes').waitFor();
  });

  await step('create it with an invite, one recovery code typed back', async () => {
    await create(await act('invite'));
    await shows(laptop, 'Noch keine Einträge');
  });

  await step('the connection breaks while saving: the input stays and is saved later', async () => {
    await act('offline', true);
    const editor = await submitLogin(laptop, 'Drucker', 'abbruch-5Tz!');
    await editor.getByRole('alert').waitFor();
    await act('offline', false);
    await button(editor, 'Speichern').click();
    await laptop.getByRole('heading', { name: 'Drucker' }).waitFor();
    assert.equal(await entry(laptop, 'Drucker').count(), 1);
  });

  await step('an entry survives lock, unlock and a restart', async () => {
    await createLogin(laptop, 'Router', 'geheim-7Rq!');
    await button(laptop, /^Sperren/).click();
    await shows(laptop, 'Symbolon ist gesperrt');
    assert.equal(await laptop.getByText('Router').count(), 0);
    const again = await open('laptop');
    await button(again, 'Mit Systemanmeldung entsperren').click();
    await reveals(again, 'Router', 'geheim-7Rq!');
  });

  await step('without the server: the local copy, read-only', async () => {
    const page = pages.get('laptop');
    await act('offline', true);
    await button(page, /^Sperren/).click();
    await button(page, 'Mit Systemanmeldung entsperren').click();
    await shows(page, 'Lokale Kopie: nur Lesen');
    await shows(page, 'Offline: Server nicht erreichbar');
    await reveals(page, 'Router', 'geheim-7Rq!');
    assert.equal(await button(page, 'Bearbeiten').count(), 0);
    await act('offline', false);
    await button(page, /^Sperren/).click();
    await button(page, 'Mit Systemanmeldung entsperren').click();
    await shows(page, 'Synchronisiert');
  });

  await step('recover on a new device, confirm it on the old one', async () => {
    const old = pages.get('laptop');
    const fresh = await open('neu');
    await enter(fresh, 'Wiederherstellen', 'alice', 'Neues Gerät');
    await button(fresh, 'Konto suchen').click();
    await button(fresh, 'Ja, er stimmt').click();
    await fresh.getByLabel('Wiederherstellungscode').fill(codes[1]);
    await button(fresh, 'Mit diesem Code wiederherstellen').click();
    await shows(fresh, 'Unbestätigtes Gerät: nur Lesen');
    await reveals(fresh, 'Router', 'geheim-7Rq!');
    assert.equal(await button(fresh, 'Neuer Eintrag').first().isDisabled(), true);

    await button(fresh, 'Einstellungen').click();
    await button(fresh, 'Bestätigung starten').click();
    const code = await fresh.getByText(/^[0-9A-Z]{2,}(-[0-9A-Z]+)+$/).textContent();
    await sync(old);
    await button(old, 'Einstellungen').click();
    await old.getByLabel('Bestätigungscode des anderen Geräts').fill(code);
    await button(old, 'Prüfen').click();
    const question = old.getByRole('dialog', { name: '„Neues Gerät“ bestätigen?' });
    await button(question, 'Bestätigen').click();
    await shows(fresh, 'Dieses Gerät ist bestätigt.');
  });

  await step('the confirmed device writes, the old one reads', async () => {
    const [old, fresh] = [pages.get('laptop'), pages.get('neu')];
    await sync(fresh);
    await button(fresh, /^Alle Einträge/).click();
    await createLogin(fresh, 'Mailkonto', 'zweites-9Xk?');
    await button(old, /^Alle Einträge/).click();
    await sync(old);
    await reveals(old, 'Mailkonto', 'zweites-9Xk?');
  });

  await step('add a device from the app: it reads at once and needs no confirmation', async () => {
    const old = pages.get('laptop');
    const tablet = await open('tablet');
    await enter(tablet, 'Koppeln', 'alice', 'Tablet');
    await button(tablet, 'Kopplung starten').click();
    await shows(tablet, 'Kein Gerät deines Kontos erwartet gerade eine Kopplung'); // only while the window is open
    await button(old, 'Einstellungen').click();
    await button(old, 'Gerät hinzufügen').click();
    const field = old.getByLabel('Kopplungscode des neuen Geräts');
    await field.waitFor();
    await button(tablet, 'Kopplung starten').click();
    await field.fill(await tablet.getByText(/^[0-9A-Z]{2,}(-[0-9A-Z]+)+$/).textContent());
    await button(old, 'Weiter').click();
    await button(old.getByRole('dialog', { name: '„Tablet“ hinzufügen?' }), 'Hinzufügen').click();
    await reveals(tablet, 'Mailkonto', 'zweites-9Xk?');
    assert.equal(await button(tablet, 'Neuer Eintrag').first().isDisabled(), false);
    await button(old, 'Tablet entfernen').waitFor();
  });

  await step('a removed device gets nothing new', async () => {
    const [old, fresh] = [pages.get('laptop'), pages.get('neu')];
    await button(old, 'Einstellungen').click();
    await button(old, 'Neues Gerät entfernen').click();
    await button(old.getByRole('dialog', { name: '„Neues Gerät“ entfernen?' }), 'Entfernen').click();
    await shows(old, 'Neues Gerät entfernt');
    await button(old, /^Alle Einträge/).click();
    await createLogin(old, 'Tresorraum', 'danach-2Wd!');
    await sync(fresh);
    await shows(fresh, 'Synchronisieren fehlgeschlagen');
    assert.equal(await entry(fresh, 'Tresorraum').count(), 0);
  });
});

test('an account from the CLI', async (t) => {
  await act('cli-init', 'bob');
  await act('cli-write', 'vom Terminal');
  const step = steps(t);
  const desktop = await open('desktop');

  await step('pair the app: it reads what the CLI wrote, and the other way round', async () => {
    await enter(desktop, 'Koppeln', 'bob', 'Desktop');
    await button(desktop, 'Kopplung starten').click();
    await act('cli-approve', await desktop.getByText(/^[0-9A-Z]{2,}(-[0-9A-Z]+)+$/).textContent());
    await entry(desktop, 'vom Terminal').waitFor();
    await createLogin(desktop, 'aus der App', 'drittes-4Hm!');
    assert.deepEqual((await act('cli-titles')).sort(), ['aus der App', 'vom Terminal']);
  });

  await step('a shared vault waits until its owner is accepted by the safety number', async () => {
    const number = await act('cli-share', 'WLAN im Büro');
    await sync(desktop);
    await button(desktop, /^Wartende Tresore/).click();
    assert.equal(await desktop.getByText('WLAN im Büro').count(), 0);
    await desktop.getByRole('button', { name: /annehmen$/ }).click();
    const dialog = desktop.getByRole('dialog', { name: 'Besitzer dieses Tresors annehmen?' });
    await button(dialog, 'Annehmen').waitFor(); // the dialog renders at once
    const groups = await dialog.getByRole('group', { name: 'Eure Sicherheitsnummer' }).locator('span').allTextContents();
    assert.equal(groups.join(' '), number);
    await dialog.getByLabel('Name für diesen Kontakt').fill('carol');
    await button(dialog, 'Annehmen').click();
    await button(desktop, /^Alle Einträge/).click();
    await entry(desktop, 'WLAN im Büro').waitFor();
  });
});

test('no page reported an error', () => {
  assert.deepEqual(problems, []);
});
