import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import type { KeySetup } from '../backend/account-types';
import type { FakeAccount } from '../backend/fake-account';
import { FakeBackend, type FakeOptions } from '../backend/fake';
import { FAKE_KEY_PIN, type FakeSecurityKey } from '../backend/fake-securitykey';
import { BackendError } from '../backend/types';
import { enterPin, nameKey, enrolKey, expectAccessible } from '../test/helpers';

type User = ReturnType<typeof userEvent.setup>;

const SINGLE = 'Wenn du diesen Schlüssel verlierst, richte dieses Gerät mit dem Wiederherstellungsblatt neu ein.';
const SECOND = 'Steck jetzt deinen zweiten Schlüssel ein.';
const HARDWARE = 'Dieses Gerät wird als hardwaregeschützt registriert: Jeder Schlüssel hat die Prüfungen bestanden.';
const SOFTWARE = 'Dieses Gerät wird nicht als hardwaregeschützt registriert, weil die Herkunft eines Schlüssels nicht bestätigt ist.';
const PENDING =
  'Die Einrichtung ist noch nicht abgeschlossen. Entsperre mit deinem Schlüssel, um das Konto beim Server anzulegen.';
const OFFER = 'Mach deinen Sicherheitsschlüssel zum Kontoschlüssel: Dann meldest du dich mit ihm auch auf einem neuen Gerät an.';
const REFUSED = 'Der Server hat die Einrichtung abgelehnt (z. B. ein ungültiger Einladungscode).';

function setup(options: FakeOptions = { securityKey: 'available' }) {
  const backend = new FakeBackend({ setup: 'new', info: { preview: false }, ...options });
  const user = userEvent.setup();
  render(<App backend={backend} />);
  return {
    backend,
    user,
    account: backend.account as FakeAccount,
    key: backend.securityKey as FakeSecurityKey,
  };
}

/** Opens "Neues Konto" and fills server, account and invite. */
async function fill(user: User) {
  await user.click(await screen.findByRole('button', { name: 'Neues Konto' }));
  await user.type(screen.getByLabelText('Server'), 'https://vault.example.org');
  await user.type(screen.getByLabelText('Konto'), 'carol');
  await user.type(screen.getByLabelText('Einladungstoken (vom Betreiber)'), 'invite-1');
}

/** Fills the form and starts the setup with a key. */
async function startWithKey(user: User) {
  await fill(user);
  await user.click(await screen.findByRole('button', { name: 'Weiter zum Schlüssel' }));
  await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel');
}

const keyItems = () => within(screen.getByRole('list', { name: 'Schlüssel für dieses Gerät' })).getAllByRole('listitem');

/** Goes from the keys to the sheet and types a code back. */
async function sheetAndConfirm(user: User, next: string) {
  await user.click(screen.getByRole('button', { name: next }));
  const codes = within(await screen.findByRole('list', { name: 'Codes' })).getAllByRole('listitem');
  const code = codes[2]?.textContent ?? '';
  await user.click(screen.getByRole('button', { name: 'Ich habe sie notiert' }));
  await user.type(screen.getByRole('textbox', { name: 'Tippe einen der Codes ein' }), code);
  await user.click(screen.getByRole('button', { name: 'Codes speichern' }));
}

describe('account creation with a security key (spec/05 §1.1, 07 KS-14b, KS-14c, KS-14g)', () => {
  it('preselects the key, anchors a confirmed key, asks for a second and adds an unconfirmed one used anyway', async () => {
    const { user, account, key, backend } = setup();
    await fill(user);
    const keyChoice = await screen.findByRole<HTMLInputElement>('radio', { name: 'Mit Sicherheitsschlüssel' });
    await waitFor(() => {
      expect(keyChoice.checked).toBe(true);
    });
    expect(screen.getByRole<HTMLInputElement>('radio', { name: 'Mit dem Schlüsselspeicher des Systems' }).checked).toBe(false);
    expect(screen.getByRole<HTMLInputElement>('radio', { name: 'Nur dieses Gerät schützen' }).checked).toBe(false);
    expect(screen.getByText(/wird ein Schlüssel zu deinem Konto: Wer ihn und seine PIN hat/)).toBeTruthy();
    expect(screen.getByText(/Dieses bleibt unbestätigt, und alle deine Geräte erfahren davon/)).toBeTruthy();
    await expectAccessible();
    const begin = vi.spyOn(account, 'beginKeySetup');
    const start = vi.spyOn(account, 'startAccount');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel');
    expect(begin).toHaveBeenCalledWith(
      {
        server: 'https://vault.example.org',
        handle: 'carol',
        deviceName: 'Desktop',
        rpId: '',
        invite: 'invite-1',
      },
      false,
    );
    expect(start).not.toHaveBeenCalled();
    expect(screen.getByText(/Berühre ihn viermal/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Weiter mit einem Schlüssel' })).toBeNull();
    await expectAccessible();

    // Every touch shows, and what it is for; the key asks for its PIN first.
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const original = account.enrollSetupKey.bind(account);
    const enrollSpy = vi.spyOn(account, 'enrollSetupKey').mockImplementation((pin) => (pin === '' ? original(pin) : gate.then(() => original(pin))));
    await user.click(screen.getByRole('button', { name: 'Schlüssel einrichten' }));
    await enterPin(user);
    expect(screen.getByText('Der Schlüssel wird angesprochen …')).toBeTruthy();
    act(() => {
      key.touch(2);
    });
    expect(screen.getByText('Berührung 2 von 4')).toBeTruthy();
    expect(screen.getAllByRole('listitem').map((item) => [item.textContent, item.ariaCurrent])).toEqual([
      ['✓Eintrag auf dem Schlüssel anlegen', null],
      ['2Geheimnis zum Entsperren erzeugen', 'step'],
      ['3Schutz durch die PIN prüfen', null],
      ['4Einmal zur Probe entsperren', null],
    ]);
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Abbrechen' }).disabled).toBe(true);
    await expectAccessible();
    release();
    await nameKey(user);
    await screen.findByText(SECOND);
    expect(enrollSpy).toHaveBeenCalledWith(FAKE_KEY_PIN);
    expect(keyItems().map((item) => item.textContent)).toEqual(['Schlüssel 1YubiKey 5 Series · Herkunft bestätigtUmbenennenEntfernen']);
    expect(screen.getByText(SINGLE)).toBeTruthy();
    expect(screen.getByText(HARDWARE)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Zweiten Schlüssel einrichten' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' })).toBeTruthy();
    await expectAccessible();

    // The second key's origin is not confirmed (05 SK-4a): a warning, and the choice first.
    await enrolKey(user, 'Zweiten Schlüssel einrichten');
    expect(await screen.findByText(/Die Herkunft von „Schlüssel 2“ ist nicht bestätigt/)).toBeTruthy();
    expect(keyItems()[1]?.textContent).toContain('Herkunft nicht bestätigt');
    expect(screen.getByText(SOFTWARE)).toBeTruthy();
    expect(screen.queryByText(SINGLE)).toBeNull();
    expect(screen.queryByRole('button', { name: 'Weiter zu den Codes' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Weiteren Schlüssel einrichten' })).toBeNull();
    await expectAccessible();
    await user.click(screen.getByRole('button', { name: 'Schlüssel 2 trotzdem verwenden' }));
    expect(screen.queryByText(/Die Herkunft von „Schlüssel 2“ ist nicht bestätigt/)).toBeNull();
    expect(keyItems()[1]?.textContent).toContain('Trotzdem verwendet');
    expect(screen.getByRole('button', { name: 'Weiteren Schlüssel einrichten' })).toBeTruthy();

    await sheetAndConfirm(user, 'Weiter zu den Codes');
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    // Step 7: the keys are offered as keys to the account right after the setup.
    expect(await screen.findByText(OFFER)).toBeTruthy();
    const status = await key.getSecurityKey();
    expect(status.authorityPending).toBe(true);
    expect(status.keys.map((k) => k.deviceOnly)).toEqual([false, false]);
    expect(status.keys).toHaveLength(2);
    expect(status.keyStoreCopy).toBe(false);
    expect(status.setupPending).toBe(false);
    expect((await backend.getSetup()).kind).toBe('ready');
  });

  it('protects only this device when chosen: the keys stay locks of this device and are not offered (05 §1.1 step 1)', async () => {
    const { user, account, key } = setup();
    await fill(user);
    await user.click(await screen.findByRole('radio', { name: 'Nur dieses Gerät schützen' }));
    expect(screen.getByText(/Der Schlüssel entsperrt nur dieses Gerät; ein neues Gerät kann sich mit ihm nicht anmelden/)).toBeTruthy();
    expect(screen.queryByText(/Wer ihn und seine PIN hat/)).toBeNull();
    await expectAccessible();
    const begin = vi.spyOn(account, 'beginKeySetup');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    expect(await screen.findByText('Gewählter Weg: Nur dieses Gerät schützen')).toBeTruthy();
    // The step names the choice; the hidden form keeps its own copy of the hint.
    expect(screen.getAllByText(/Als Kontoschlüssel registrieren kannst du ihn später noch/)).toHaveLength(2);
    expect(begin).toHaveBeenCalledWith(expect.objectContaining({ handle: 'carol' }), true);
    await enrolKey(user);
    await screen.findByText(SECOND);
    await sheetAndConfirm(user, 'Weiter mit einem Schlüssel');
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    const status = await key.getSecurityKey();
    expect(status.authorityPending).toBe(false);
    expect(status.keys[0]).toMatchObject({ deviceOnly: true, canRegister: true, authority: false });
    expect(screen.queryByText(OFFER)).toBeNull();
  });

  it('removes a key whose origin is not confirmed and goes on with one key', async () => {
    const { user, account, key } = setup();
    await startWithKey(user);
    key.nextConfirmed = false;
    await enrolKey(user);
    expect(await screen.findByText(/Die Herkunft von „Schlüssel 1“ ist nicht bestätigt/)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Schlüssel 1 trotzdem verwenden' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Weiter mit einem Schlüssel' })).toBeNull();
    const remove = vi.spyOn(account, 'removeSetupKey');
    await user.click(screen.getByRole('button', { name: 'Schlüssel 1 entfernen' }));
    expect(await screen.findByRole('button', { name: 'Schlüssel einrichten' })).toBeTruthy();
    expect(remove).toHaveBeenCalledWith('fake-key-1');
    expect(screen.queryByRole('list', { name: 'Schlüssel für dieses Gerät' })).toBeNull();
    key.nextConfirmed = true;
    await enrolKey(user);
    await screen.findByText(SECOND);
    expect(keyItems().map((item) => item.textContent)).toEqual(['Schlüssel 1YubiKey 5 Series · Herkunft bestätigtUmbenennenEntfernen']);
    const finish = vi.spyOn(account, 'finishKeySetup');
    await sheetAndConfirm(user, 'Weiter mit einem Schlüssel');
    expect(finish).toHaveBeenCalledOnce();
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    expect((await key.getSecurityKey()).keys).toHaveLength(1);
  });

  it('asks for the PIN, names a wrong PIN and other key failures, and stops at the maximum', async () => {
    const { user, account, key } = setup();
    await startWithKey(user);
    await user.click(screen.getByRole('button', { name: 'Schlüssel einrichten' }));
    expect(document.activeElement).toBe(await screen.findByLabelText('PIN'));
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByRole('dialog').textContent).toContain('Das ist nicht das Passwort dieses PCs.');
    await expectAccessible();
    await enterPin(user, '0000');
    expect((await screen.findByRole('alert')).textContent).toContain('Die PIN stimmt nicht');
    expect(screen.getByLabelText<HTMLInputElement>('PIN').value).toBe('');
    await enterPin(user);
    await nameKey(user, ' Am Bund ');
    expect(keyItems()[0]?.textContent).toContain('Am Bund');
    await screen.findByText(SECOND);
    expect(screen.queryByRole('alert')).toBeNull();
    // Another name, and a refused one.
    await user.click(screen.getByRole('button', { name: 'Am Bund umbenennen' }));
    const rename = within(await screen.findByRole('dialog', { name: 'Umbenennen' }));
    await user.clear(rename.getByLabelText('Name'));
    expect(rename.getByRole<HTMLButtonElement>('button', { name: 'Speichern' }).disabled).toBe(true);
    await user.type(rename.getByLabelText('Name'), 'x'.repeat(101));
    await user.click(rename.getByRole('button', { name: 'Speichern' }));
    expect((await rename.findByRole('alert')).textContent).toBe('Dieser Name ist leer oder zu lang.');
    await user.clear(rename.getByLabelText('Name'));
    await user.type(rename.getByLabelText('Name'), 'Zuhause');
    await user.click(rename.getByRole('button', { name: 'Speichern' }));
    expect(await screen.findByRole('button', { name: 'Zuhause entfernen' })).toBeTruthy();
    key.fail = 'security-key-enrolled';
    await user.click(screen.getByRole('button', { name: 'Zweiten Schlüssel einrichten' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Dieser Schlüssel entsperrt das Gerät schon. Schließe einen anderen an.');
    expect(keyItems()).toHaveLength(1);
    key.fail = 'security-key-unsuitable';
    await user.click(screen.getByRole('button', { name: 'Zweiten Schlüssel einrichten' }));
    await waitFor(() => {
      expect(screen.getByRole('alert').textContent).toContain('Der Schlüssel ist ungeeignet');
    });
    // Up to four keys (KS-9), then the button goes.
    for (let i = 0; i < 3; i++) {
      key.nextConfirmed = true;
      await enrolKey(user, i === 0 ? 'Zweiten Schlüssel einrichten' : 'Weiteren Schlüssel einrichten');
      await waitFor(() => {
        expect(keyItems()).toHaveLength(i + 2);
      });
    }
    expect(screen.getByText('Es sind bereits 4 Schlüssel eingetragen, mehr geht nicht.')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Weiteren Schlüssel einrichten' })).toBeNull();
    await expect(account.enrollSetupKey(FAKE_KEY_PIN)).rejects.toThrow('invalid');
  });

  it('cancels with the keys shown and reports a refused start', async () => {
    const { user, account } = setup();
    await fill(user);
    account.fail = 'rp-mismatch';
    await user.click(await screen.findByRole('button', { name: 'Weiter zum Schlüssel' }));
    expect((await screen.findByRole('alert')).textContent).toContain('andere Passkey-RP-ID');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel');
    const cancel = vi.spyOn(account, 'cancelSetup');
    await user.click(screen.getByRole('button', { name: 'Abbrechen' }));
    expect(cancel).toHaveBeenCalledOnce();
    expect(await screen.findByRole('button', { name: 'Weiter zum Schlüssel' })).toBeTruthy();
    expect(screen.getByLabelText<HTMLInputElement>('Konto').value).toBe('carol');
    await expect(account.enrollSetupKey(FAKE_KEY_PIN)).rejects.toThrow('not-found');
  });

  it('takes the system key store when chosen, and offers only it without key access', async () => {
    const { user, account } = setup();
    await fill(user);
    await user.click(await screen.findByRole('radio', { name: 'Mit dem Schlüsselspeicher des Systems' }));
    expect(screen.getByText(/mit der Anmeldung des Systems entsperrt/)).toBeTruthy();
    await expectAccessible();
    const begin = vi.spyOn(account, 'beginKeySetup');
    await user.click(screen.getByRole('button', { name: 'Weiter zu den Codes' }));
    expect(await screen.findByRole('list', { name: 'Codes' })).toBeTruthy();
    expect(begin).not.toHaveBeenCalled();
  });

  it('offers only the system key store when the app reaches no keys', async () => {
    const { user, account } = setup({});
    await fill(user);
    expect(screen.getByText('Dieses Gerät wird mit dem Schlüsselspeicher des Systems geschützt.')).toBeTruthy();
    expect(screen.queryByRole('radio')).toBeNull();
    await expect(
      account.beginKeySetup({ server: 'https://x', handle: 'h', deviceName: 'd', rpId: '', invite: 'i' }, false),
    ).rejects.toThrow('unavailable');
    await expectAccessible();
  });

  it('offers only the system key store when the key status says so', async () => {
    const backend = new FakeBackend({ setup: 'new', info: { preview: false }, securityKey: 'available' });
    const key = backend.securityKey as FakeSecurityKey;
    const original = key.getSecurityKey.bind(key);
    key.getSecurityKey = () => original().then((status) => ({ ...status, available: false }));
    const user = userEvent.setup();
    render(<App backend={backend} />);
    await fill(user);
    expect(await screen.findByText('Dieses Gerät wird mit dem Schlüsselspeicher des Systems geschützt.')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Weiter zu den Codes' })).toBeTruthy();
  });

  it('keeps an unreachable setup for the next key unlock, which completes it', async () => {
    const { user, account, key, backend } = setup();
    await startWithKey(user);
    await enrolKey(user);
    await screen.findByText(SECOND);
    account.server = 'unavailable';
    await sheetAndConfirm(user, 'Weiter mit einem Schlüssel');
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('der Server war nicht erreichbar');
    await expectAccessible();
    expect((await backend.getSetup()).kind).toBe('ready');
    expect(await backend.getLockState()).toBe('locked');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Sperrbildschirm' }));
    expect(await screen.findByText(PENDING)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Mit Systemanmeldung entsperren' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Einrichtung verwerfen' })).toBeNull();
    await expectAccessible();
    // Still offline: the hint stays.
    key.server = 'unavailable';
    await user.click(screen.getByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' }));
    await enterPin(user);
    expect((await screen.findByRole('alert')).textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    expect(screen.getByText(PENDING)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' }));
    await enterPin(user);
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    expect((await key.getSecurityKey()).setupPending).toBe(false);
  });

  it('says that the server refused the setup and discards it on the lock screen after a confirmation', async () => {
    const { user, account, backend } = setup();
    await startWithKey(user);
    await enrolKey(user);
    await screen.findByText(SECOND);
    account.server = 'setup-refused';
    await sheetAndConfirm(user, 'Weiter mit einem Schlüssel');
    expect((await screen.findByRole('alert')).textContent).toContain('Der Server hat die Einrichtung abgelehnt');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Sperrbildschirm' }));
    expect(await screen.findByText(REFUSED)).toBeTruthy();
    expect(screen.queryByText(PENDING)).toBeNull();
    await expectAccessible();
    const cancel = vi.spyOn(account, 'cancelSetup');
    await user.click(screen.getByRole('button', { name: 'Einrichtung verwerfen' }));
    const dialog = await screen.findByRole('dialog', { name: 'Einrichtung verwerfen?' });
    expect(dialog.textContent).toContain('Das Wiederherstellungsblatt dieser Einrichtung ist danach ungültig.');
    await expectAccessible();
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    expect(cancel).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Einrichtung verwerfen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Verwerfen' }));
    expect(await screen.findByRole('heading', { name: 'Dieses Gerät einrichten' })).toBeTruthy();
    expect(cancel).toHaveBeenCalledOnce();
    expect((await backend.getSetup()).kind).toBe('new');
  });

  it('turns a refusal at the key unlock into the refused state', async () => {
    const { user, account, key } = setup();
    await startWithKey(user);
    await enrolKey(user);
    await screen.findByText(SECOND);
    account.server = 'unavailable';
    await sheetAndConfirm(user, 'Weiter mit einem Schlüssel');
    await user.click(await screen.findByRole('button', { name: 'Weiter zum Sperrbildschirm' }));
    await screen.findByText(PENDING);
    key.server = 'setup-refused';
    await user.click(screen.getByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' }));
    await enterPin(user);
    expect((await screen.findByRole('alert')).textContent).toBe('Der Server hat die Einrichtung abgelehnt.');
    expect(screen.getByText(REFUSED)).toBeTruthy();
    expect(screen.queryByText(PENDING)).toBeNull();
    expect(screen.getByRole('button', { name: 'Einrichtung verwerfen' })).toBeTruthy();
    expect((await key.getSecurityKey()).setupRefused).toBe(true);
    await expectAccessible();
  });

  it('shows other failures of the confirmation in the form, as without keys', async () => {
    const { user, account } = setup();
    await startWithKey(user);
    await enrolKey(user);
    await screen.findByText(SECOND);
    await user.click(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' }));
    await user.click(await screen.findByRole('button', { name: 'Ich habe sie notiert' }));
    account.fail = 'invalid';
    await user.type(screen.getByRole('textbox', { name: 'Tippe einen der Codes ein' }), 'AAAA');
    await user.click(screen.getByRole('button', { name: 'Codes speichern' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Die Eingaben sind unvollständig oder ungültig.');
    expect(await screen.findByRole('button', { name: 'Weiter zum Schlüssel' })).toBeTruthy();
  });

  it('refuses in the fake what the backend refuses', async () => {
    const { account } = setup();
    const request = { server: 'https://x', handle: 'h', deviceName: 'd', rpId: '', invite: 'i' };
    await expect(account.removeSetupKey('x')).rejects.toThrow('not-found');
    await expect(account.finishKeySetup()).rejects.toThrow('not-found');
    await expect(account.beginKeySetup({ ...request, invite: ' ' }, false)).rejects.toThrow('invalid');
    const started: KeySetup = await account.beginKeySetup(request, false);
    expect(started).toEqual({ keys: [], max: 4, storage: 'software' });
    await expect(account.removeSetupKey('x')).rejects.toThrow('not-found');
    await expect(account.finishKeySetup()).rejects.toThrow('invalid');
    await expect(account.enrollSetupKey('')).rejects.toBeInstanceOf(BackendError);
    const one = await account.enrollSetupKey(FAKE_KEY_PIN);
    expect(one.storage).toBe('hardware');
    await account.finishKeySetup();
    await expect(account.enrollSetupKey(FAKE_KEY_PIN)).rejects.toThrow('not-found');
    await account.cancelSetup();
    await expect(account.confirmAccount('x')).rejects.toThrow('not-found');
  });
});
