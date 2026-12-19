import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { FakeBackend, type FakeOptions } from '../backend/fake';
import type { FakeSecurityKey } from '../backend/fake-securitykey';
import { FAKE_KEY_PIN, FAKE_MAX_KEYS } from '../backend/fake-securitykey';
import { BackendError } from '../backend/types';
import { expectAccessible, renderApp, renderWithBackend } from '../test/helpers';
import { SecurityKeyCard, SecurityKeySection } from './SecurityKeyCard';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const card = () => within(screen.getByRole('region', { name: 'Sicherheitsschlüssel' }));
const keyList = () => within(card().getByRole('list', { name: 'Eingetragene Schlüssel' }));
const SINGLE = 'Wenn du diesen Schlüssel verlierst, richte das Gerät mit dem Wiederherstellungsblatt neu ein. Ein zweiter Schlüssel verhindert das.';
const SECOND_TIP = 'Ein zweiter Schlüssel dient als Ersatz, falls du später nur noch mit Schlüsseln entsperrst.';
const PENDING =
  'Deine Schlüssel schützen bisher nur dieses Gerät. Als Kontoschlüssel registriert, melden sie dich auch auf einem neuen Gerät an.';
const OFFER = 'Mach deinen Sicherheitsschlüssel zum Kontoschlüssel: Dann meldest du dich mit ihm auch auf einem neuen Gerät an.';
const UNCHECKED = 'Vor den Prüfungen eingerichtet – entfernen und neu hinzufügen, um nur noch mit Schlüsseln zu entsperren';

/** A promise the test settles itself, to see the state while a call runs. */
function deferred() {
  let resolve: () => void = () => undefined;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

describe('LockScreen with a security key (spec/07 KS-10)', () => {
  it('unlocks with the key: no PIN first, then the PIN the key asks for, a wrong PIN asks again', async () => {
    const backend = new FakeBackend({ securityKey: 'enrolled' });
    const user = userEvent.setup();
    render(<App backend={backend} />);
    const button = await screen.findByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' });
    expect(screen.getByRole('button', { name: 'Mit Systemanmeldung entsperren' })).toBeTruthy();
    await user.click(button);
    const pin = await screen.findByLabelText('PIN des Sicherheitsschlüssels');
    expect(document.activeElement).toBe(pin);
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Weiter' }).disabled).toBe(true);
    await expectAccessible();
    await user.type(pin, '0000');
    await user.click(screen.getByRole('button', { name: 'Weiter' }));
    expect((await screen.findByRole('alert')).textContent).toContain('Die PIN stimmt nicht');
    expect(screen.getByLabelText<HTMLInputElement>('PIN des Sicherheitsschlüssels').value).toBe('');
    await user.type(screen.getByLabelText('PIN des Sicherheitsschlüssels'), FAKE_KEY_PIN);
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
  });

  it('reports a missing key and offers no key without an enrolment', async () => {
    const backend = new FakeBackend({ securityKey: 'enrolled' });
    const user = userEvent.setup();
    render(<App backend={backend} />);
    const button = await screen.findByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' });
    (backend.securityKey as FakeSecurityKey).fail = 'security-key';
    await user.click(button);
    expect((await screen.findByRole('alert')).textContent).toContain('Kein passender Sicherheitsschlüssel');
    expect(screen.getByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' })).toBeTruthy();
  });

  it('names a key that does not unlock this device and a device that changed meanwhile', async () => {
    const backend = new FakeBackend({ securityKey: 'enrolled' });
    const user = userEvent.setup();
    render(<App backend={backend} />);
    const key = backend.securityKey as FakeSecurityKey;
    key.fail = 'security-key-unknown';
    await user.click(await screen.findByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Dieser Sicherheitsschlüssel entsperrt dieses Gerät nicht.');
    key.fail = 'changed';
    await user.click(screen.getByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' }));
    await waitFor(() => {
      expect(screen.getByRole('alert').textContent).toBe('Währenddessen hat sich etwas geändert. Bitte erneut versuchen.');
    });
    key.fail = 'security-key-busy';
    await user.click(screen.getByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' }));
    await waitFor(() => {
      expect(screen.getByRole('alert').textContent).toContain('Gerade läuft schon eine Aktion mit dem Sicherheitsschlüssel.');
    });
    await expectAccessible();
  });

  it('says that it loads while the key status is unknown', async () => {
    const backend = new FakeBackend({ securityKey: { keys: 1, keyStoreCopy: false } });
    const key = backend.securityKey as FakeSecurityKey;
    const original = key.getSecurityKey.bind(key);
    const gate = deferred();
    key.getSecurityKey = () => gate.promise.then(original);
    render(<App backend={backend} />);
    const lock = () => screen.getByRole('region', { name: 'Symbolon ist gesperrt' });
    expect((await within(await screen.findByRole('region', { name: 'Symbolon ist gesperrt' })).findByRole('status')).textContent).toBe(
      'Wird geladen …',
    );
    expect(lock().getAttribute('aria-busy')).toBe('true');
    expect(within(lock()).queryByRole('button')).toBeNull();
    await expectAccessible();
    gate.resolve();
    expect(await screen.findByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' })).toBeTruthy();
    expect(within(lock()).queryByRole('status')).toBeNull();
    expect(lock().getAttribute('aria-busy')).toBe('false');
  });

  it('names the missing device broker of the Flatpak and its emergency path', async () => {
    const backend = new FakeBackend({ securityKey: 'enrolled' });
    const user = userEvent.setup();
    render(<App backend={backend} />);
    const button = await screen.findByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' });
    (backend.securityKey as FakeSecurityKey).fail = 'security-key-broker';
    await user.click(button);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Der Vermittler für Sicherheitsschlüssel ist nicht installiert');
    expect(alert.textContent).toContain('space.symbolon.Desktop.Hid');
    expect(alert.textContent).toContain('flatpak override --user --device=all space.symbolon.Desktop');
  });

  it('shows no key button when none is enrolled or the host has none', async () => {
    render(<App backend={new FakeBackend({ securityKey: 'available' })} />);
    await screen.findByRole('button', { name: 'Mit Systemanmeldung entsperren' });
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' })).toBeNull();
    });
  });

  it('offers only the keys once the key store copy is gone (KS-11, KS-14)', async () => {
    const backend = new FakeBackend({ securityKey: { keys: 2, keyStoreCopy: false } });
    const user = userEvent.setup();
    render(<App backend={backend} />);
    const button = await screen.findByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' });
    expect(document.activeElement).toBe(button);
    expect(screen.queryByRole('button', { name: 'Mit Systemanmeldung entsperren' })).toBeNull();
    await expectAccessible();
    await user.click(button);
    await user.type(await screen.findByLabelText('PIN des Sicherheitsschlüssels'), FAKE_KEY_PIN);
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
  });

  it('keeps the system prompt when the key status fails to load', async () => {
    const backend = new FakeBackend({ securityKey: { keys: 1, keyStoreCopy: false } });
    (backend.securityKey as FakeSecurityKey).getSecurityKey = () => Promise.reject(new BackendError('unavailable'));
    render(<App backend={backend} />);
    expect(await screen.findByRole('button', { name: 'Mit Systemanmeldung entsperren' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' })).toBeNull();
  });
});

describe('SecurityKeyCard (spec/07 KS-9, KS-11, KS-14b)', () => {
  async function openSettings(securityKey: NonNullable<FakeOptions['securityKey']>) {
    const app = await renderApp({ securityKey });
    await app.user.click(nav().getByRole('button', { name: 'Einstellungen' }));
    await screen.findByRole('heading', { name: 'Sicherheitsschlüssel' });
    return { ...app, key: app.backend.securityKey as FakeSecurityKey };
  }

  it('enrols the key with its PIN and four touches, and removes it again after a confirmation', async () => {
    const { user, key } = await openSettings('available');
    expect(card().queryByRole('list', { name: 'Eingetragene Schlüssel' })).toBeNull();
    expect(card().queryByRole('button', { name: 'Nur noch mit Sicherheitsschlüssel entsperren' })).toBeNull();
    await user.click(card().getByRole('button', { name: 'Angeschlossenen Schlüssel einrichten' }));
    await user.type(await card().findByLabelText('PIN des Sicherheitsschlüssels'), FAKE_KEY_PIN);
    await expectAccessible();
    const original = key.enrollSecurityKey.bind(key);
    const gate = deferred();
    key.enrollSecurityKey = (pin) => gate.promise.then(() => original(pin));
    await user.click(card().getByRole('button', { name: 'Weiter' }));
    expect(card().getByRole('button', { name: 'Berühre den Schlüssel viermal, jedes Mal, wenn er blinkt …' })).toBeTruthy();
    gate.resolve();
    expect(await card().findByText('Schlüssel 1')).toBeTruthy();
    expect(card().getByText('YubiKey 5 Series · Herkunft bestätigt')).toBeTruthy();
    // With the key store's copy a lost key costs nothing: only a quiet tip, no warning.
    expect(card().queryByText(SINGLE)).toBeNull();
    expect(card().getByText(SECOND_TIP)).toBeTruthy();
    expect(card().queryByText(UNCHECKED)).toBeNull();
    expect(screen.getAllByText('Sicherheitsschlüssel eingerichtet').length).toBeGreaterThan(0);
    expect((await key.getSecurityKey()).enrolled).toBe(true);
    await expectAccessible();
    await user.click(card().getByRole('button', { name: 'Schlüssel 1 entfernen' }));
    const dialog = await screen.findByRole('dialog', { name: 'Schlüssel 1 entfernen?' });
    expect(dialog.textContent).toContain('Schlüssel 1 entsperrt dieses Gerät danach nicht mehr.');
    await expectAccessible();
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    expect((await key.getSecurityKey()).enrolled).toBe(true);
    await user.click(card().getByRole('button', { name: 'Schlüssel 1 entfernen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Entfernen' }));
    expect(await card().findByRole('button', { name: 'Angeschlossenen Schlüssel einrichten' })).toBeTruthy();
    expect((await key.getSecurityKey()).enrolled).toBe(false);
  });

  it('lists two keys and removes one', async () => {
    const { user, key } = await openSettings({ keys: 2 });
    const items = await waitFor(() => keyList().getAllByRole('listitem'));
    expect(items.map((item) => item.textContent)).toEqual([
      'Schlüssel 1YubiKey 5 Series · Herkunft bestätigtEntfernenAls Kontoschlüssel registrieren',
      'Schlüssel 2Herkunft nicht bestätigtEntfernenAls Kontoschlüssel registrieren',
    ]);
    // With the key store's copy the app offers no step 7, so there is nothing to decline.
    expect(card().queryByRole('button', { name: /nur für dieses Gerät verwenden/ })).toBeNull();
    expect(card().queryByText(PENDING)).toBeNull();
    expect(card().queryByText(SINGLE)).toBeNull();
    expect(card().queryByText(SECOND_TIP)).toBeNull();
    const [first] = (await key.getSecurityKey()).keys;
    await user.click(card().getByRole('button', { name: 'Schlüssel 1 entfernen' }));
    await user.click(within(await screen.findByRole('dialog', { name: 'Schlüssel 1 entfernen?' })).getByRole('button', { name: 'Entfernen' }));
    await waitFor(() => {
      expect(keyList().getAllByRole('listitem')).toHaveLength(1);
    });
    const left = (await key.getSecurityKey()).keys;
    expect(left).toHaveLength(1);
    expect(left[0]?.id).not.toBe(first?.id);
    expect(card().getByText(SECOND_TIP)).toBeTruthy();
    expect(card().queryByText(SINGLE)).toBeNull();
  });

  it('adds keys up to the maximum, then offers no more', async () => {
    const { user, key } = await openSettings({ keys: FAKE_MAX_KEYS - 1 });
    await user.click(await card().findByRole('button', { name: 'Weiteren Schlüssel hinzufügen' }));
    await user.type(await card().findByLabelText('PIN des Sicherheitsschlüssels'), FAKE_KEY_PIN);
    await user.click(card().getByRole('button', { name: 'Weiter' }));
    expect(await card().findByText(`Es sind bereits ${String(FAKE_MAX_KEYS)} Schlüssel eingetragen, mehr geht nicht.`)).toBeTruthy();
    expect(card().queryByRole('button', { name: 'Weiteren Schlüssel hinzufügen' })).toBeNull();
    expect(keyList().getAllByRole('listitem')).toHaveLength(FAKE_MAX_KEYS);
    await expect(key.enrollSecurityKey(FAKE_KEY_PIN)).rejects.toMatchObject({ code: 'invalid' });
  });

  it('refuses a key that is enrolled already or unsuitable', async () => {
    const { user, key } = await openSettings('enrolled');
    key.fail = 'security-key-enrolled';
    await user.click(await card().findByRole('button', { name: 'Weiteren Schlüssel hinzufügen' }));
    expect((await card().findByRole('alert')).textContent).toBe('Dieser Schlüssel entsperrt das Gerät schon. Schließe einen anderen an.');
    key.fail = 'security-key-unsuitable';
    await user.click(card().getByRole('button', { name: 'Weiteren Schlüssel hinzufügen' }));
    await waitFor(() => {
      expect(card().getByRole('alert').textContent).toContain('Der Schlüssel ist ungeeignet');
    });
    expect((await key.getSecurityKey()).keys).toHaveLength(1);
  });

  it('deletes the key store copy after a confirmation and a key ceremony with the PIN', async () => {
    const { user, key } = await openSettings({ keys: 2 });
    await user.click(await card().findByRole('button', { name: 'Nur noch mit Sicherheitsschlüssel entsperren' }));
    const dialog = await screen.findByRole('dialog', { name: 'Nur noch mit Sicherheitsschlüssel entsperren?' });
    expect(dialog.textContent).toContain('Einer der eingetragenen Schlüssel bestätigt das mit Berührung und PIN');
    expect(dialog.textContent).toContain('die Kopie im Schlüsselbund gelöscht.');
    expect(dialog.textContent).toContain('Der letzte Schlüssel lässt sich dann nicht mehr entfernen.');
    expect(dialog.textContent).toContain('„software“');
    expect(dialog.textContent).not.toContain('Trage vorher einen zweiten ein');
    await expectAccessible();
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    expect((await key.getSecurityKey()).keyStoreCopy).toBe(true);
    expect(card().queryByLabelText('PIN des Sicherheitsschlüssels')).toBeNull();
    await user.click(card().getByRole('button', { name: 'Nur noch mit Sicherheitsschlüssel entsperren' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Kopie löschen' }));
    // The first attempt goes without the PIN; the key asks for it.
    const pin = await card().findByLabelText('PIN des Sicherheitsschlüssels');
    expect((await key.getSecurityKey()).keyStoreCopy).toBe(true);
    await expectAccessible();
    await user.type(pin, '0000');
    await user.click(card().getByRole('button', { name: 'Weiter' }));
    expect((await card().findByRole('alert')).textContent).toContain('Die PIN stimmt nicht');
    expect((await key.getSecurityKey()).keyStoreCopy).toBe(true);
    await user.type(card().getByLabelText('PIN des Sicherheitsschlüssels'), FAKE_KEY_PIN);
    await user.click(card().getByRole('button', { name: 'Weiter' }));
    expect(
      await card().findByText('Nur noch die eingetragenen Schlüssel entsperren dieses Gerät; der letzte lässt sich nicht entfernen.'),
    ).toBeTruthy();
    expect(card().queryByRole('button', { name: 'Nur noch mit Sicherheitsschlüssel entsperren' })).toBeNull();
    expect((await key.getSecurityKey()).keyStoreCopy).toBe(false);
  });

  it('advises a second key before the copy of a single key goes', async () => {
    const { user, key } = await openSettings('enrolled');
    await user.click(await card().findByRole('button', { name: 'Nur noch mit Sicherheitsschlüssel entsperren' }));
    const dialog = await screen.findByRole('dialog', { name: 'Nur noch mit Sicherheitsschlüssel entsperren?' });
    expect(dialog.textContent).toContain(
      'Du hast nur einen Schlüssel eingetragen. Trage vorher einen zweiten ein: Geht der einzige verloren, hilft nur noch das Wiederherstellungsblatt.',
    );
    key.fail = 'security-key';
    await user.click(within(dialog).getByRole('button', { name: 'Kopie löschen' }));
    expect((await card().findByRole('alert')).textContent).toContain('Kein passender Sicherheitsschlüssel');
    expect((await key.getSecurityKey()).keyStoreCopy).toBe(true);
    expect(card().getByRole('button', { name: 'Nur noch mit Sicherheitsschlüssel entsperren' })).toBeTruthy();
  });

  it('marks a key enrolled before the checks, which keeps the key store copy', async () => {
    const { user, key } = await openSettings({ keys: 2, unchecked: 1 });
    const items = await waitFor(() => keyList().getAllByRole('listitem'));
    expect(items[0]?.textContent).toContain(UNCHECKED);
    expect(items[1]?.textContent).not.toContain(UNCHECKED);
    await expectAccessible();
    await user.click(card().getByRole('button', { name: 'Nur noch mit Sicherheitsschlüssel entsperren' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Kopie löschen' }));
    expect((await card().findByRole('alert')).textContent).toBe(
      'Ein Schlüssel wurde vor den Prüfungen eingerichtet und kann nicht der einzige Weg ins Gerät werden. Entferne ihn und füge ihn neu hinzu.',
    );
    expect(card().queryByLabelText('PIN des Sicherheitsschlüssels')).toBeNull();
    expect((await key.getSecurityKey()).keyStoreCopy).toBe(true);
    // Removed and added again, the key passes the checks.
    await user.click(card().getByRole('button', { name: 'Schlüssel 1 entfernen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Entfernen' }));
    await waitFor(() => {
      expect(card().queryByText(UNCHECKED)).toBeNull();
    });
    await expect(key.removeKeyStoreCopy(FAKE_KEY_PIN)).resolves.toBeUndefined();
    await expect(key.removeKeyStoreCopy('')).resolves.toBeUndefined();
    const locked = new FakeBackend({ locked: true, securityKey: { keys: 1, unchecked: 1 } });
    expect((await (locked.securityKey as FakeSecurityKey).getSecurityKey()).keys[0]?.unchecked).toBe(false);
  });

  it('keeps the last key without a key store copy', async () => {
    const { user, key } = await openSettings({ keys: 2, keyStoreCopy: false });
    await user.click(await card().findByRole('button', { name: 'Schlüssel 2 entfernen' }));
    await user.click(within(await screen.findByRole('dialog', { name: 'Schlüssel 2 entfernen?' })).getByRole('button', { name: 'Entfernen' }));
    const last = await card().findByRole<HTMLButtonElement>('button', { name: 'Schlüssel 1 entfernen' });
    await waitFor(() => {
      expect(last.disabled).toBe(true);
    });
    expect(card().getByText(SINGLE)).toBeTruthy();
    expect(card().queryByText(SECOND_TIP)).toBeNull();
    const [only] = (await key.getSecurityKey()).keys;
    await expect(key.removeSecurityKey(only?.id ?? '')).rejects.toMatchObject({ code: 'security-key-last' });
    await expect(key.removeSecurityKey('missing')).rejects.toMatchObject({ code: 'not-found' });
  });

  it('shows failures of enrolment and removal', async () => {
    const { user, key } = await openSettings('enrolled');
    const backend = new FakeBackend({ locked: true, securityKey: 'enrolled' });
    const locked = backend.securityKey as FakeSecurityKey;
    await expect(locked.removeSecurityKey('fake-key-1')).rejects.toThrow(BackendError);
    await expect(locked.enrollSecurityKey(FAKE_KEY_PIN)).rejects.toThrow(BackendError);
    await expect(locked.removeKeyStoreCopy(FAKE_KEY_PIN)).rejects.toThrow(BackendError);
    expect((await locked.getSecurityKey()).keys[0]?.aaguid).toBe('');
    const none = new FakeBackend({ locked: true, securityKey: 'available' });
    await expect((none.securityKey as FakeSecurityKey).unlockWithSecurityKey(FAKE_KEY_PIN)).rejects.toThrow(BackendError);
    const empty = new FakeBackend({ locked: false, securityKey: 'available' });
    await expect((empty.securityKey as FakeSecurityKey).removeKeyStoreCopy(FAKE_KEY_PIN)).rejects.toMatchObject({ code: 'invalid' });
    key.removeSecurityKey = () => Promise.reject(new BackendError('unavailable'));
    await user.click(await card().findByRole('button', { name: 'Schlüssel 1 entfernen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Entfernen' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
  });

  it('registers a key as a key to the account with its name, two touches and the PIN (05 §1.1 step 7)', async () => {
    const { user, key } = await openSettings({ keys: 2, keyStoreCopy: false });
    expect(await card().findByText(PENDING)).toBeTruthy();
    expect(card().getByRole('button', { name: 'Schlüssel 1 nur für dieses Gerät verwenden' })).toBeTruthy();
    await user.click(card().getByRole('button', { name: 'Schlüssel 1 als Kontoschlüssel registrieren' }));
    expect(card().getByText(/Schließe nur Schlüssel 1 an\. Zwei Berührungen/)).toBeTruthy();
    expect(card().getByLabelText<HTMLInputElement>('Name im Konto').value).toBe('YubiKey 5 Series');
    // One registration at a time.
    expect(card().getByRole<HTMLButtonElement>('button', { name: 'Schlüssel 2 als Kontoschlüssel registrieren' }).disabled).toBe(true);
    await expectAccessible();
    await user.clear(card().getByLabelText('Name im Konto'));
    await user.type(card().getByLabelText('Name im Konto'), 'Schlüssel am Bund');
    await user.click(card().getByRole('button', { name: 'Registrieren' }));
    const pin = await card().findByLabelText('PIN des Sicherheitsschlüssels');
    await user.type(pin, FAKE_KEY_PIN);
    const original = key.registerKeyAuthority.bind(key);
    const gate = deferred();
    key.registerKeyAuthority = (p, name) => gate.promise.then(() => original(p, name));
    await user.click(card().getByRole('button', { name: 'Weiter' }));
    expect(card().getByRole('button', { name: 'Berühre den Schlüssel zweimal, jedes Mal, wenn er blinkt …' })).toBeTruthy();
    gate.resolve();
    expect(await card().findByText('Kontoschlüssel')).toBeTruthy();
    expect(key.registered).toEqual([{ id: 'fake-key-1', name: 'Schlüssel am Bund' }]);
    expect(screen.getAllByText('Der Schlüssel ist jetzt ein Kontoschlüssel').length).toBeGreaterThan(0);
    const items = keyList().getAllByRole('listitem');
    expect(items[0]?.textContent).toBe('Schlüssel 1KontoschlüsselYubiKey 5 Series · Herkunft bestätigtEntfernen');
    expect(card().getByText(PENDING)).toBeTruthy(); // key 2 is still open
    await expectAccessible();

    // Removing a key to the account here takes only this device's lock (KS-13d, KS-14f).
    await user.click(card().getByRole('button', { name: 'Schlüssel 1 entfernen' }));
    const dialog = await screen.findByRole('dialog', { name: 'Schlüssel 1 entfernen?' });
    expect(dialog.textContent).toContain('Das entfernt ihn nur als Schloss dieses Geräts.');
    expect(dialog.textContent).toContain('Den Passkey entfernst du unter „Geräte“.');
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    await user.click(card().getByRole('button', { name: 'Schlüssel 2 entfernen' }));
    const other = await screen.findByRole('dialog', { name: 'Schlüssel 2 entfernen?' });
    expect(other.textContent).not.toContain('Passkey');
    await user.click(within(other).getByRole('button', { name: 'Abbrechen' }));

    // The second key, whose model is unknown, gets the generic name.
    await user.click(card().getByRole('button', { name: 'Schlüssel 2 als Kontoschlüssel registrieren' }));
    expect(card().getByLabelText<HTMLInputElement>('Name im Konto').value).toBe('Sicherheitsschlüssel');
    await user.click(card().getByRole('button', { name: 'Abbrechen' }));
    expect(card().queryByLabelText('Name im Konto')).toBeNull();
  });

  it('keeps a key for this device only, which can still be registered later', async () => {
    const { user, key } = await openSettings({ keys: 1, keyStoreCopy: false });
    const decline = vi.spyOn(key, 'declineKeyAuthority');
    await user.click(await card().findByRole('button', { name: 'Schlüssel 1 nur für dieses Gerät verwenden' }));
    expect(await card().findByText('Nur für dieses Gerät')).toBeTruthy();
    expect(decline).toHaveBeenCalledWith('fake-key-1');
    expect(screen.getAllByText('Schlüssel 1 schützt nur dieses Gerät').length).toBeGreaterThan(0);
    expect(card().queryByRole('button', { name: 'Schlüssel 1 nur für dieses Gerät verwenden' })).toBeNull();
    expect(card().queryByText(PENDING)).toBeNull();
    expect(card().getByRole('button', { name: 'Schlüssel 1 als Kontoschlüssel registrieren' })).toBeTruthy();
    const status = await key.getSecurityKey();
    expect(status.authorityPending).toBe(false);
    expect(status.keys[0]).toMatchObject({ deviceOnly: true, canRegister: true, authority: false });
    await expectAccessible();
    await expect(key.declineKeyAuthority('missing')).rejects.toMatchObject({ code: 'not-found' });
    key.declineKeyAuthority = () => Promise.reject(new BackendError('unavailable'));
    await expect(key.declineKeyAuthority('fake-key-1')).rejects.toThrow(BackendError);
  });

  it('names the failures of a registration', async () => {
    const { user, key } = await openSettings({ keys: 2, keyStoreCopy: false });
    await user.click(await card().findByRole('button', { name: 'Schlüssel 1 als Kontoschlüssel registrieren' }));
    await user.clear(card().getByLabelText('Name im Konto'));
    await user.click(card().getByRole('button', { name: 'Registrieren' }));
    expect((await card().findByRole('alert')).textContent).toBe('Die Eingaben sind unvollständig oder ungültig.');
    await user.type(card().getByLabelText('Name im Konto'), 'Bund');
    // A key that does not unlock this device (KS-14f).
    key.connected = 'foreign';
    await user.click(card().getByRole('button', { name: 'Registrieren' }));
    await user.type(await card().findByLabelText('PIN des Sicherheitsschlüssels'), FAKE_KEY_PIN);
    await user.click(card().getByRole('button', { name: 'Weiter' }));
    await waitFor(() => {
      expect(card().getByRole('alert').textContent).toBe('Dieser Sicherheitsschlüssel entsperrt dieses Gerät nicht.');
    });
    key.connected = null;
    key.fail = 'security-key';
    await user.type(card().getByLabelText('PIN des Sicherheitsschlüssels'), FAKE_KEY_PIN);
    await user.click(card().getByRole('button', { name: 'Weiter' }));
    await waitFor(() => {
      expect(card().getByRole('alert').textContent).toContain('Kein passender Sicherheitsschlüssel');
    });
    key.fail = 'unavailable';
    await user.type(card().getByLabelText('PIN des Sicherheitsschlüssels'), FAKE_KEY_PIN);
    await user.click(card().getByRole('button', { name: 'Weiter' }));
    await waitFor(() => {
      expect(card().getByRole('alert').textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
    await user.type(card().getByLabelText('PIN des Sicherheitsschlüssels'), '0000');
    await user.click(card().getByRole('button', { name: 'Weiter' }));
    await waitFor(() => {
      expect(card().getByRole('alert').textContent).toContain('Die PIN stimmt nicht');
    });
    expect(key.registered).toEqual([]);
    expect((await key.getSecurityKey()).keys.every((k) => !k.authority)).toBe(true);
    // The fake refuses what the backend refuses.
    await expect(key.registerKeyAuthority(FAKE_KEY_PIN, ' ')).rejects.toMatchObject({ code: 'invalid' });
    key.connected = 'fake-key-2';
    await key.registerKeyAuthority(FAKE_KEY_PIN, 'Zwei');
    key.connected = 'fake-key-2';
    await expect(key.registerKeyAuthority(FAKE_KEY_PIN, 'Zwei')).rejects.toMatchObject({ code: 'security-key-unknown' });
    key.connected = null;
    await key.registerKeyAuthority(FAKE_KEY_PIN, 'Eins');
    await expect(key.registerKeyAuthority(FAKE_KEY_PIN, 'Drei')).rejects.toMatchObject({ code: 'invalid' });
    expect((await key.getSecurityKey()).authorityPending).toBe(false);
    const locked = new FakeBackend({ locked: true, securityKey: { keys: 1, keyStoreCopy: false } });
    const lockedKey = locked.securityKey as FakeSecurityKey;
    await expect(lockedKey.registerKeyAuthority(FAKE_KEY_PIN, 'x')).rejects.toMatchObject({ code: 'locked' });
    await expect(lockedKey.declineKeyAuthority('fake-key-1')).rejects.toMatchObject({ code: 'locked' });
    const lockedStatus = await lockedKey.getSecurityKey();
    expect(lockedStatus.authorityPending).toBe(false);
    expect(lockedStatus.keys[0]).toMatchObject({ canRegister: false, deviceOnly: false });
  });

  it('shows nothing without security keys, a load failure with a retry', async () => {
    const empty = renderWithBackend(<SecurityKeySection />, new FakeBackend({ locked: false }));
    expect(empty.container.textContent).toBe('');
    empty.unmount();
    const backend = new FakeBackend({ locked: false, securityKey: 'available' });
    const key = backend.securityKey as FakeSecurityKey;
    let calls = 0;
    const original = key.getSecurityKey.bind(key);
    key.getSecurityKey = () => {
      calls++;
      return calls === 1 ? Promise.reject(new BackendError('unavailable')) : original();
    };
    const user = userEvent.setup();
    renderWithBackend(<SecurityKeyCard securityKey={key} />, backend);
    await user.click(await screen.findByRole('button', { name: /erneut/i }));
    expect(await screen.findByRole('button', { name: 'Angeschlossenen Schlüssel einrichten' })).toBeTruthy();
    const unavailable = new FakeBackend({ locked: false, securityKey: 'available' });
    const k2 = unavailable.securityKey as FakeSecurityKey;
    k2.getSecurityKey = () => Promise.resolve({ available: false, enrolled: false, keys: [], keyStoreCopy: true, max: FAKE_MAX_KEYS, setupPending: false, setupRefused: false, authorityPending: false });
    const r = renderWithBackend(<SecurityKeyCard securityKey={k2} />, unavailable);
    await waitFor(() => {
      expect(r.container.textContent).toBe('');
    });
  });
});

describe('the offer of 05 §1.1 step 7 in the main view', () => {
  it('leads to the settings while a key is not a key to the account yet, and goes once all are', async () => {
    const { user, backend } = await renderApp({ securityKey: { keys: 1, keyStoreCopy: false } });
    expect(await screen.findByText(OFFER)).toBeTruthy();
    await expectAccessible();
    await user.click(screen.getByRole('button', { name: 'Einrichten' }));
    await screen.findByRole('heading', { name: 'Sicherheitsschlüssel' });
    expect(screen.queryByText(OFFER)).toBeNull();
    await user.click(await card().findByRole('button', { name: 'Schlüssel 1 als Kontoschlüssel registrieren' }));
    await user.click(card().getByRole('button', { name: 'Registrieren' }));
    await user.type(await card().findByLabelText('PIN des Sicherheitsschlüssels'), FAKE_KEY_PIN);
    await user.click(card().getByRole('button', { name: 'Weiter' }));
    expect(await card().findByText('Kontoschlüssel')).toBeTruthy();
    await user.click(nav().getByRole('button', { name: /Alle Einträge/ }));
    await screen.findByRole('heading', { name: 'Alle Einträge' });
    await waitFor(() => {
      expect(screen.queryByText(OFFER)).toBeNull();
    });
    expect((backend.securityKey as FakeSecurityKey).registered).toEqual([{ id: 'fake-key-1', name: 'YubiKey 5 Series' }]);
  });

  it('hides the offer until the next unlock on "later", and shows none for keys kept or registered', async () => {
    const { user } = await renderApp({ securityKey: { keys: 1, keyStoreCopy: false } });
    await user.click(await screen.findByRole('button', { name: 'Später' }));
    expect(screen.queryByText(OFFER)).toBeNull();
    await user.click(nav().getByRole('button', { name: 'Einstellungen' }));
    await user.click(nav().getByRole('button', { name: /Alle Einträge/ }));
    await screen.findByRole('heading', { name: 'Alle Einträge' });
    expect(screen.queryByText(OFFER)).toBeNull();
  });

  it('offers nothing with the key store copy or with keys to the account only', async () => {
    for (const securityKey of [{ keys: 1 }, { keys: 2, keyStoreCopy: false, authorities: 2 }]) {
      const app = await renderApp({ securityKey });
      await waitFor(async () => {
        expect((await (app.backend.securityKey as FakeSecurityKey).getSecurityKey()).authorityPending).toBe(false);
      });
      expect(screen.queryByText(OFFER)).toBeNull();
      app.unmount();
    }
  });
});
