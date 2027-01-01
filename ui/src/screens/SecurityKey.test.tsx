import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { FakeBackend, type FakeOptions } from '../backend/fake';
import type { FakeSecurityKey } from '../backend/fake-securitykey';
import { FAKE_KEY_PIN, FAKE_MAX_KEYS } from '../backend/fake-securitykey';
import { BackendError } from '../backend/types';
import { enterPin, expectAccessible, nameKey, renderApp, renderWithBackend } from '../test/helpers';
import { SecurityKeyCard, SecurityKeySection } from './SecurityKeyCard';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const card = () => within(screen.getByRole('region', { name: 'Sicherheitsschlüssel' }));
const keyList = () => within(card().getByRole('list', { name: 'Eingetragene Schlüssel' }));
const SINGLE = 'Wenn du diesen Schlüssel verlierst, richte das Gerät mit dem Wiederherstellungsblatt neu ein. Ein zweiter Schlüssel verhindert das.';
const SECOND_TIP = 'Ein zweiter Schlüssel dient als Ersatz, falls du später nur noch mit Schlüsseln entsperrst.';
const PENDING =
  'Deine Schlüssel schützen bisher nur dieses Gerät. Als Kontoschlüssel registriert, melden sie dich auch auf einem neuen Gerät an.';
const OFFER = '„Schlüssel 1“ entsperrt schon dieses Gerät. Jetzt wird er auch ein Schlüssel zu deinem Konto.';
const OFFER_TWO =
  '„Schlüssel 1“ und „Schlüssel 2“ entsperren schon dieses Gerät. Jetzt werden sie auch Schlüssel zu deinem Konto. Schließe zuerst einen davon an.';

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
    expect(document.activeElement).toBe(await screen.findByLabelText('PIN'));
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Weiter' }).disabled).toBe(true);
    await expectAccessible();
    await enterPin(user, '0000');
    expect((await screen.findByRole('alert')).textContent).toContain('Die PIN stimmt nicht');
    expect(screen.getByLabelText<HTMLInputElement>('PIN').value).toBe('');
    await enterPin(user);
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
    expect(alert.textContent).toContain('Der Vermittler für Sicherheitsschlüssel und TPM-Chip ist nicht installiert');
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
    await enterPin(user);
    expect(await screen.findByRole('dialog', { name: 'Schlüssel im Konto eintragen' })).toBeTruthy();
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
    if (typeof securityKey === 'object' && securityKey.keyStoreCopy === false) {
      await app.user.click(await screen.findByRole('button', { name: 'Später' })); // the offer after the unlock
    }
    await app.user.click(nav().getByRole('button', { name: 'Einstellungen' }));
    await screen.findByRole('heading', { name: 'Sicherheitsschlüssel' });
    return { ...app, key: app.backend.securityKey as FakeSecurityKey };
  }

  it('enrols the key with its PIN and four touches, and removes it again after a confirmation', async () => {
    const { user, key } = await openSettings('available');
    expect(card().queryByRole('list', { name: 'Eingetragene Schlüssel' })).toBeNull();
    expect(card().queryByRole('button', { name: 'Nur noch mit Sicherheitsschlüssel entsperren' })).toBeNull();
    await user.click(card().getByRole('button', { name: 'Angeschlossenen Schlüssel einrichten' }));
    await screen.findByLabelText('PIN');
    await expectAccessible();
    const original = key.enrollSecurityKey.bind(key);
    const gate = deferred();
    key.enrollSecurityKey = (pin) => gate.promise.then(() => original(pin));
    await enterPin(user);
    act(() => {
      key.touch(1);
    });
    expect(card().getByText('Berührung 1 von 4')).toBeTruthy();
    expect(card().getByRole<HTMLInputElement>('checkbox').disabled).toBe(true); // too late for another choice
    // The same PIN then makes it a key to the account (KS-13a).
    const register = key.registerKeyAuthority.bind(key);
    const second = deferred();
    key.registerKeyAuthority = (...args) => second.promise.then(() => register(...args));
    gate.resolve();
    await waitFor(() => {
      act(() => {
        key.touch(1);
      });
      expect(card().getByText('Berührung 1 von 2')).toBeTruthy();
    });
    second.resolve();
    await nameKey(user);
    expect(await card().findByText('Kontoschlüssel')).toBeTruthy();
    expect(key.registered).toEqual([{ id: 'fake-key-1', name: 'YubiKey 5 Series' }]);
    expect(card().getByText('YubiKey 5 Series · Herkunft bestätigt')).toBeTruthy();
    // With the key store's copy a lost key costs nothing: only a quiet tip, no warning.
    expect(card().queryByText(SINGLE)).toBeNull();
    expect(card().getByText(SECOND_TIP)).toBeTruthy();
    expect(screen.getAllByText('Sicherheitsschlüssel eingerichtet').length).toBeGreaterThan(0);
    expect((await key.getSecurityKey()).enrolled).toBe(true);
    await expectAccessible();
    await user.click(card().getByRole('button', { name: 'YubiKey 5 Series entfernen' }));
    const dialog = await screen.findByRole('dialog', { name: '„YubiKey 5 Series“ entfernen?' });
    expect(dialog.textContent).toContain('„YubiKey 5 Series“ entsperrt dieses Gerät danach nicht mehr.');
    await expectAccessible();
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    expect((await key.getSecurityKey()).enrolled).toBe(true);
    await user.click(card().getByRole('button', { name: 'YubiKey 5 Series entfernen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Entfernen' }));
    expect(await card().findByRole('button', { name: 'Angeschlossenen Schlüssel einrichten' })).toBeTruthy();
    expect((await key.getSecurityKey()).enrolled).toBe(false);
  });

  it('keeps a new key for this device when the user ticks it, and as its lock when it cannot become a key to the account', async () => {
    const { user, key } = await openSettings('available');
    const register = vi.spyOn(key, 'registerKeyAuthority');
    const add = async (name: string) => {
      await user.click(await card().findByRole('button', { name }));
      await enterPin(user);
      await nameKey(user);
    };
    await user.click(card().getByRole('checkbox', { name: 'Nur für dieses Gerät, nicht für das Konto' }));
    await expectAccessible();
    await add('Angeschlossenen Schlüssel einrichten');
    expect(await card().findByText('Nur für dieses Gerät')).toBeTruthy();
    expect(register).not.toHaveBeenCalled();

    // The server is away: the key unlocks this device, and its row offers the rest again.
    await user.click(card().getByRole('checkbox'));
    register.mockRejectedValueOnce(new BackendError('unavailable'));
    key.nextConfirmed = true;
    await add('Weiteren Schlüssel hinzufügen');
    expect(await card().findByRole('button', { name: 'Schlüssel 2 als Kontoschlüssel registrieren' })).toBeTruthy();
    expect(
      screen.getAllByText('Der Schlüssel entsperrt dieses Gerät, ist aber noch kein Kontoschlüssel. Der Dienst ist gerade nicht erreichbar.').length,
    ).toBeGreaterThan(0);

    // An unconfirmed device registers none (UC-2).
    const status = key.getSecurityKey.bind(key);
    key.getSecurityKey = () => status().then((now) => ({ ...now, keys: now.keys.map((k) => ({ ...k, canRegister: false })) }));
    await add('Weiteren Schlüssel hinzufügen');
    expect(register).toHaveBeenCalledOnce();
    expect(
      screen.getAllByText(/noch kein Kontoschlüssel. Das geht erst auf einem bestätigten Gerät mit Verbindung zum Server/).length,
    ).toBeGreaterThan(0);
  });

  it('asks before a key of unconfirmed origin becomes a key to the account (05 SK-4a)', async () => {
    const { user, key } = await openSettings('available');
    const register = vi.spyOn(key, 'registerKeyAuthority');
    key.nextConfirmed = false;
    await user.click(await card().findByRole('button', { name: 'Angeschlossenen Schlüssel einrichten' }));
    await enterPin(user);
    expect(register).not.toHaveBeenCalled();
    await nameKey(user, 'Bastelei');
    const dialog = within(await screen.findByRole('dialog', { name: 'Schlüssel im Konto eintragen' }));
    expect((await dialog.findByRole('note')).textContent).toContain('ist nicht bestätigt');
    expect(register).not.toHaveBeenCalled();
    await expectAccessible();
    await user.click(dialog.getByRole('button', { name: 'Eintragen' }));
    await enterPin(user);
    expect(await card().findByText('Kontoschlüssel')).toBeTruthy();
    expect(register).toHaveBeenLastCalledWith(FAKE_KEY_PIN, 'Sicherheitsschlüssel', ['fake-key-1'], true);
  });

  it('keeps the new key in the list when its choice cannot be stored', async () => {
    const { user, key } = await openSettings('available');
    key.declineKeyAuthority = () => Promise.reject(new BackendError('unavailable'));
    await user.click(card().getByRole('checkbox'));
    await user.click(await card().findByRole('button', { name: 'Angeschlossenen Schlüssel einrichten' }));
    await enterPin(user);
    await nameKey(user);
    expect(keyList().getAllByRole('listitem')).toHaveLength(1);
  });

  it('lists two keys and removes one', async () => {
    const { user, key } = await openSettings({ keys: 2 });
    const items = await waitFor(() => keyList().getAllByRole('listitem'));
    expect(items.map((item) => item.textContent)).toEqual([
      'Schlüssel 1YubiKey 5 Series · Herkunft bestätigtAls Kontoschlüssel registrieren',
      'Schlüssel 2Herkunft nicht bestätigtAls Kontoschlüssel registrieren',
    ]);
    // With the key store's copy the app offers no step 7, so there is nothing to decline.
    expect(card().queryByRole('button', { name: /nur für dieses Gerät verwenden/ })).toBeNull();
    expect(card().queryByText(PENDING)).toBeNull();
    expect(card().queryByText(SINGLE)).toBeNull();
    expect(card().queryByText(SECOND_TIP)).toBeNull();
    const [first] = (await key.getSecurityKey()).keys;
    await user.click(card().getByRole('button', { name: 'Schlüssel 1 entfernen' }));
    await user.click(within(await screen.findByRole('dialog', { name: '„Schlüssel 1“ entfernen?' })).getByRole('button', { name: 'Entfernen' }));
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
    key.nextConfirmed = true;
    await user.click(await card().findByRole('button', { name: 'Weiteren Schlüssel hinzufügen' }));
    await enterPin(user);
    await nameKey(user, 'Ersatz');
    expect(await card().findByText('Ersatz')).toBeTruthy();
    expect(await card().findByText(`Es sind bereits ${String(FAKE_MAX_KEYS)} Schlüssel eingetragen, mehr geht nicht.`)).toBeTruthy();
    expect(card().queryByRole('button', { name: 'Weiteren Schlüssel hinzufügen' })).toBeNull();
    expect(keyList().getAllByRole('listitem')).toHaveLength(FAKE_MAX_KEYS);
    await expect(key.enrollSecurityKey(FAKE_KEY_PIN)).rejects.toMatchObject({ code: 'invalid' });
  });

  it('renames a key, one of this device and one of the account', async () => {
    const { user, key } = await openSettings({ keys: 2, authorities: 1 });
    for (const [old, name, hint] of [
      ['Schlüssel 1', 'Am Bund', 'Alle deine Geräte zeigen den neuen Namen.'],
      ['Schlüssel 2', 'Zuhause', 'Der Name steht nur auf diesem Gerät'],
    ] as const) {
      await user.click(await card().findByRole('button', { name: `${old} umbenennen` }));
      const dialog = await screen.findByRole('dialog', { name: 'Umbenennen' });
      expect(dialog.textContent).toContain(hint);
      await expectAccessible();
      await user.clear(within(dialog).getByLabelText('Name'));
      await user.type(within(dialog).getByLabelText('Name'), name);
      await user.click(within(dialog).getByRole('button', { name: 'Speichern' }));
      expect(await card().findByText(name)).toBeTruthy();
    }
    expect((await key.getSecurityKey()).keys.map((k) => k.name)).toEqual(['Am Bund', 'Zuhause']);
    await expect(key.renameSecurityKey('missing', 'x')).rejects.toMatchObject({ code: 'not-found' });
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
    expect(dialog.textContent).toContain('die Kopie im Schlüsselspeicher gelöscht.');
    expect(dialog.textContent).toContain('Der letzte Schlüssel lässt sich dann nicht mehr entfernen.');
    expect(dialog.textContent).toContain('Die Einstufung des Geräts ändert sich dadurch nicht.');
    expect(dialog.textContent).not.toContain('Trage vorher einen zweiten ein');
    await expectAccessible();
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    expect((await key.getSecurityKey()).keyStoreCopy).toBe(true);
    expect(screen.queryByLabelText('PIN')).toBeNull();
    await user.click(card().getByRole('button', { name: 'Nur noch mit Sicherheitsschlüssel entsperren' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Kopie löschen' }));
    // The first attempt goes without the PIN; the key asks for it.
    await screen.findByLabelText('PIN');
    expect((await key.getSecurityKey()).keyStoreCopy).toBe(true);
    await expectAccessible();
    await enterPin(user, '0000');
    expect((await screen.findByRole('alert')).textContent).toContain('Die PIN stimmt nicht');
    expect((await key.getSecurityKey()).keyStoreCopy).toBe(true);
    await enterPin(user);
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

  it('keeps the last key without a key store copy', async () => {
    const { user, key } = await openSettings({ keys: 2, keyStoreCopy: false });
    await expect(key.removeKeyStoreCopy('')).resolves.toBeUndefined(); // nothing left to remove, so no PIN is asked for
    await user.click(await card().findByRole('button', { name: 'Schlüssel 2 entfernen' }));
    await user.click(within(await screen.findByRole('dialog', { name: '„Schlüssel 2“ entfernen?' })).getByRole('button', { name: 'Entfernen' }));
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
    await user.click(card().getByRole('button', { name: 'Schlüssel 1 als Kontoschlüssel registrieren' }));
    const open = await screen.findByRole('dialog', { name: 'Schlüssel im Konto eintragen' });
    expect(open.textContent).toContain('„Schlüssel 1“ entsperrt schon dieses Gerät. Jetzt wird er auch ein Schlüssel zu deinem Konto.');
    expect(open.textContent).toContain('kann von überall ein neues Gerät hinzufügen');
    await expectAccessible();
    await user.click(within(open).getByRole('button', { name: 'Eintragen' }));
    await screen.findByLabelText('PIN');
    const original = key.registerKeyAuthority.bind(key);
    const gate = deferred();
    key.registerKeyAuthority = (...args) => gate.promise.then(() => original(...args));
    await enterPin(user);
    act(() => {
      key.touch(2);
    });
    expect(screen.getByText('Berührung 2 von 2')).toBeTruthy();
    // The ceremony cannot be taken back, so nothing pretends to.
    expect(within(open).getByRole<HTMLButtonElement>('button', { name: 'Später' }).disabled).toBe(true);
    expect(within(open).getByRole<HTMLButtonElement>('button', { name: 'Nur für dieses Gerät' }).disabled).toBe(true);
    await user.keyboard('{Escape}');
    expect(screen.getByRole('dialog', { name: 'Schlüssel im Konto eintragen' })).toBeTruthy();
    gate.resolve();
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(await card().findByText('Kontoschlüssel')).toBeTruthy();
    expect(key.registered).toEqual([{ id: 'fake-key-1', name: 'YubiKey 5 Series' }]);
    expect(screen.getAllByText('Der Schlüssel ist jetzt ein Kontoschlüssel').length).toBeGreaterThan(0);
    const items = keyList().getAllByRole('listitem');
    expect(items[0]?.textContent).toBe('YubiKey 5 SeriesKontoschlüsselYubiKey 5 Series · Herkunft bestätigt');
    expect(card().getByText(PENDING)).toBeTruthy(); // key 2 is still open
    await expectAccessible();

    // Removing a key to the account here takes only this device's lock (KS-13d, KS-14f).
    await user.click(card().getByRole('button', { name: 'YubiKey 5 Series entfernen' }));
    const dialog = await screen.findByRole('dialog', { name: '„YubiKey 5 Series“ entfernen?' });
    expect(dialog.textContent).toContain('Das entfernt ihn nur als Schloss dieses Geräts.');
    expect(dialog.textContent).toContain('Den Passkey entfernst du unter „Geräte“.');
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    await user.click(card().getByRole('button', { name: 'Schlüssel 2 entfernen' }));
    const other = await screen.findByRole('dialog', { name: '„Schlüssel 2“ entfernen?' });
    expect(other.textContent).not.toContain('Passkey');
    await user.click(within(other).getByRole('button', { name: 'Abbrechen' }));

    // The second key, whose model is unknown, gets the generic name.
    const register = vi.spyOn(key, 'registerKeyAuthority');
    await user.click(card().getByRole('button', { name: 'Schlüssel 2 als Kontoschlüssel registrieren' }));
    expect((await screen.findByRole('note')).textContent).toContain('Die Herkunft von „Schlüssel 2“ ist nicht bestätigt');
    await user.click(await screen.findByRole('button', { name: 'Eintragen' }));
    await screen.findByLabelText('PIN');
    expect(register).toHaveBeenCalledWith('', 'Sicherheitsschlüssel', ['fake-key-2'], true);
    await user.click(screen.getAllByRole('button', { name: 'Abbrechen' }).at(-1) as HTMLElement);
    await user.click(await screen.findByRole('button', { name: 'Später' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('keeps a key for this device only, which can still be registered later', async () => {
    const { user, key } = await openSettings({ keys: 1, keyStoreCopy: false });
    await user.click(await card().findByRole('button', { name: 'Schlüssel 1 als Kontoschlüssel registrieren' }));
    const spare = key.declineKeyAuthority.bind(key);
    key.declineKeyAuthority = () => Promise.reject(new BackendError('unavailable'));
    await user.click(await screen.findByRole('button', { name: 'Nur für dieses Gerät' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    key.declineKeyAuthority = spare;
    const decline = vi.spyOn(key, 'declineKeyAuthority');
    await user.click(screen.getByRole('button', { name: 'Nur für dieses Gerät' }));
    expect(await card().findByText('Nur für dieses Gerät')).toBeTruthy();
    expect(decline).toHaveBeenCalledWith('fake-key-1');
    expect(screen.getAllByText('Nur für dieses Gerät: „Schlüssel 1“').length).toBeGreaterThan(0);
    expect(card().queryByText(PENDING)).toBeNull();
    expect(card().getByRole('button', { name: 'Schlüssel 1 als Kontoschlüssel registrieren' })).toBeTruthy();
    const status = await key.getSecurityKey();
    expect(status.authorityPending).toBe(false);
    expect(status.keys[0]).toMatchObject({ deviceOnly: true, canRegister: true, authority: false });
    await expectAccessible();
    // Decided already: the dialog of that key does not ask again.
    await user.click(card().getByRole('button', { name: 'Schlüssel 1 als Kontoschlüssel registrieren' }));
    await screen.findByRole('button', { name: 'Eintragen' });
    expect(screen.queryByRole('button', { name: 'Nur für dieses Gerät' })).toBeNull();
    await expect(key.declineKeyAuthority('missing')).rejects.toMatchObject({ code: 'not-found' });
    key.declineKeyAuthority = () => Promise.reject(new BackendError('unavailable'));
    await expect(key.declineKeyAuthority('fake-key-1')).rejects.toThrow(BackendError);
  });

  it('names the failures of a registration', async () => {
    const { user, key } = await openSettings({ keys: 2, keyStoreCopy: false });
    await user.click(await card().findByRole('button', { name: 'Schlüssel 1 als Kontoschlüssel registrieren' }));
    const start = async () => {
      await user.click(await screen.findByRole('button', { name: 'Eintragen' }));
    };
    const alert = async (text: string) => {
      await waitFor(() => {
        expect(within(screen.getByRole('dialog')).getByRole('alert').textContent).toContain(text);
      });
    };
    // A key that does not unlock this device (KS-14f).
    key.connected = 'foreign';
    await start();
    await enterPin(user);
    await alert('Dieser Sicherheitsschlüssel entsperrt dieses Gerät nicht.');
    key.connected = null;
    key.fail = 'security-key';
    await start();
    await alert('Kein passender Sicherheitsschlüssel');
    key.fail = 'unavailable';
    await start();
    await alert('Der Dienst ist gerade nicht erreichbar.');
    await start();
    await enterPin(user, '0000');
    await alert('Die PIN stimmt nicht');
    expect(key.registered).toEqual([]);
    expect((await key.getSecurityKey()).keys.every((k) => !k.authority)).toBe(true);
    // The fake refuses what the backend refuses.
    const both = ['fake-key-1', 'fake-key-2'];
    await expect(key.registerKeyAuthority(FAKE_KEY_PIN, ' ', both, true)).rejects.toMatchObject({ code: 'invalid' });
    key.connected = 'fake-key-2';
    await expect(key.registerKeyAuthority(FAKE_KEY_PIN, 'Zwei', ['fake-key-1'], true)).rejects.toMatchObject({ code: 'security-key-unknown' });
    await expect(key.registerKeyAuthority(FAKE_KEY_PIN, 'Zwei', both, false)).rejects.toMatchObject({ code: 'security-key-unconfirmed' });
    await key.registerKeyAuthority(FAKE_KEY_PIN, 'Zwei', both, true);
    key.connected = 'fake-key-2';
    await expect(key.registerKeyAuthority(FAKE_KEY_PIN, 'Zwei', both, true)).rejects.toMatchObject({ code: 'security-key-unknown' });
    key.connected = null;
    await key.registerKeyAuthority(FAKE_KEY_PIN, 'Eins', both, false);
    await expect(key.registerKeyAuthority(FAKE_KEY_PIN, 'Drei', both, true)).rejects.toMatchObject({ code: 'invalid' });
    expect((await key.getSecurityKey()).authorityPending).toBe(false);
    const locked = new FakeBackend({ locked: true, securityKey: { keys: 1, keyStoreCopy: false } });
    const lockedKey = locked.securityKey as FakeSecurityKey;
    await expect(lockedKey.registerKeyAuthority(FAKE_KEY_PIN, 'x', ['fake-key-1'], true)).rejects.toMatchObject({ code: 'locked' });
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
  it('registers one key after the other in a dialog, and goes once all are keys to the account', async () => {
    const { user, backend } = await renderApp({ securityKey: { keys: 2, keyStoreCopy: false } });
    expect(await screen.findByText(OFFER_TWO)).toBeTruthy();
    await expectAccessible();
    await user.click(screen.getByRole('button', { name: 'Eintragen' }));
    await enterPin(user);
    expect(await screen.findByText(OFFER.replace('1', '2'))).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Eintragen' }));
    await enterPin(user);
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    // The models differ and any key may be connected: the first gets the generic name.
    expect((backend.securityKey as FakeSecurityKey).registered.map((key) => key.name)).toEqual(['Sicherheitsschlüssel', 'Sicherheitsschlüssel']);
  });

  it('keeps all keys for this device on "only for this device"', async () => {
    const { user, backend } = await renderApp({ securityKey: { keys: 2, keyStoreCopy: false } });
    await user.click(await screen.findByRole('button', { name: 'Nur für dieses Gerät' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect((await (backend.securityKey as FakeSecurityKey).getSecurityKey()).keys.map((key) => key.deviceOnly)).toEqual([true, true]);
  });

  it('hides the offer until the next unlock on "later"', async () => {
    const { user } = await renderApp({ securityKey: { keys: 1, keyStoreCopy: false } });
    expect(await screen.findByText(OFFER)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Später' }));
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
