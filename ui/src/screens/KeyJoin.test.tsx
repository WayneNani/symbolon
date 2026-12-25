import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { FAKE_RECOVERY_CODE, type FakeAccount } from '../backend/fake-account';
import { FAKE_PAIRING_CODE, FakeBackend, type FakeOptions } from '../backend/fake';
import { FAKE_KEY_PIN, type FakeSecurityKey } from '../backend/fake-securitykey';
import { BackendError } from '../backend/types';
import { expectAccessible } from '../test/helpers';

type User = ReturnType<typeof userEvent.setup>;

const RP_ID = 'Passkey-RP-ID (optional)';
const PAIR_HINT = /wird nach dem Koppeln ein Schlüssel zu deinem Konto: Wer ihn und seine PIN hat/;
const RECOVER_HINT = /Sobald ein anderes Gerät dieses bestätigt hat, wird er ein Schlüssel zu deinem Konto/;
const KEYS_ONLY = 'Kein Schlüsselspeicher des Systems gefunden. Du kannst dieses Gerät nur mit einem Sicherheitsschlüssel schützen.';
const SECOND = 'Steck jetzt deinen zweiten Schlüssel ein.';

function setup(options: FakeOptions = {}) {
  const backend = new FakeBackend({ setup: 'new', info: { preview: false }, securityKey: 'available', ...options });
  const user = userEvent.setup();
  render(<App backend={backend} />);
  return { backend, user, account: backend.account as FakeAccount, key: backend.securityKey as FakeSecurityKey };
}

/** Fills server and account (and the RP ID where given) on the current tab. */
async function fill(user: User, rpId = '') {
  await user.type(await screen.findByLabelText('Server'), 'https://vault.example.org');
  await user.type(screen.getByLabelText('Konto'), 'carol');
  if (rpId !== '') {
    await user.type(screen.getByLabelText(RP_ID), rpId);
  }
}

/** Waits until the key is preselected (the key status is loaded). */
async function keyPreselected() {
  const choice = await screen.findByRole<HTMLInputElement>('radio', { name: 'Mit Sicherheitsschlüssel' });
  await waitFor(() => {
    expect(choice.checked).toBe(true);
  });
}

/** Anchors the connected key with the fake's PIN. */
async function enrol(user: User, button = 'Schlüssel einrichten') {
  await user.type(screen.getByLabelText('PIN des Sicherheitsschlüssels (optional)'), FAKE_KEY_PIN);
  await user.click(screen.getByRole('button', { name: button }));
}

const keyItems = () => within(screen.getByRole('list', { name: 'Schlüssel für dieses Gerät' })).getAllByRole('listitem');

describe('pairing with a security key (spec/05 §1.1 last paragraph, §3, OI-282)', () => {
  it('anchors the keys before the pairing, shows the code and keeps the keys once the other device accepted', async () => {
    const { backend, user, account, key } = setup();
    await keyPreselected();
    expect(screen.getByRole('button', { name: 'Koppeln', pressed: true })).toBeTruthy();
    expect(screen.getByText(PAIR_HINT)).toBeTruthy();
    expect(screen.getByRole('radio', { name: 'Nur dieses Gerät schützen' })).toBeTruthy();
    expect(screen.getByRole('radio', { name: 'Mit dem Schlüsselspeicher des Systems' })).toBeTruthy();
    expect(screen.getByText(/Die Schlüssel brauchen sie vor dem Koppeln/)).toBeTruthy();
    await expectAccessible();
    // The key store's pairing takes the RP ID from the other device: no field there.
    await user.click(screen.getByRole('radio', { name: 'Mit dem Schlüsselspeicher des Systems' }));
    expect(screen.queryByLabelText(RP_ID)).toBeNull();
    expect(screen.getByRole('button', { name: 'Kopplung starten' })).toBeTruthy();
    await user.click(screen.getByRole('radio', { name: 'Mit Sicherheitsschlüssel' }));
    await fill(user, 'passkey.example.org');
    const begin = vi.spyOn(account, 'beginKeyPairing');
    const plain = vi.spyOn(backend, 'startPairing');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    expect(await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel')).toBeTruthy();
    expect(begin).toHaveBeenCalledWith(
      { server: 'https://vault.example.org', handle: 'carol', deviceName: 'Desktop', rpId: 'passkey.example.org' },
      false,
    );
    expect(plain).not.toHaveBeenCalled();
    expect(screen.getAllByText(PAIR_HINT)).toHaveLength(2); // the step and the hidden form
    await enrol(user);
    await screen.findByText(SECOND);
    key.nextConfirmed = true;
    await enrol(user, 'Zweiten Schlüssel einrichten');
    await waitFor(() => {
      expect(keyItems()).toHaveLength(2);
    });
    await expectAccessible();
    const start = vi.spyOn(account, 'startKeyPairing');
    await user.click(screen.getByRole('button', { name: 'Kopplungscode anzeigen' }));
    expect(await screen.findByRole('heading', { name: 'Kopplungscode' })).toBeTruthy();
    expect(start).toHaveBeenCalledOnce();
    expect(screen.getByText(FAKE_PAIRING_CODE)).toBeTruthy();
    expect((await backend.getSetup()).kind).toBe('pairing');
    await waitFor(() => {
      expect(() => {
        backend.approvePairing();
      }).not.toThrow();
    });
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    const status = await key.getSecurityKey();
    expect(status.keys).toHaveLength(2);
    expect(status.keyStoreCopy).toBe(false);
    // Step 7 (KS-13b or KS-13a): the app offers the keys as keys to the account.
    expect(status.authorityPending).toBe(true);
  });

  it('protects only this device when chosen and drops the keys when the pairing is cancelled', async () => {
    const { backend, user, account, key } = setup();
    await keyPreselected();
    await user.click(screen.getByRole('radio', { name: 'Nur dieses Gerät schützen' }));
    expect(screen.queryByText(PAIR_HINT)).toBeNull();
    expect(screen.getByLabelText(RP_ID)).toBeTruthy();
    await fill(user);
    const begin = vi.spyOn(account, 'beginKeyPairing');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    expect(await screen.findByText('Gewählter Weg: Nur dieses Gerät schützen')).toBeTruthy();
    expect(begin).toHaveBeenCalledWith(expect.objectContaining({ rpId: '' }), true);
    await enrol(user);
    await screen.findByText(SECOND);
    await user.click(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' }));
    expect(await screen.findByText(FAKE_PAIRING_CODE)).toBeTruthy();
    const cancel = vi.spyOn(backend, 'cancelPairing');
    await user.click(screen.getByRole('button', { name: 'Abbrechen' }));
    expect(await screen.findByRole('button', { name: 'Weiter zum Schlüssel' })).toBeTruthy();
    expect(cancel).toHaveBeenCalledOnce();
    expect(screen.queryByRole('alert')).toBeNull();
    expect((await backend.getSetup()).kind).toBe('new');
    await expect(account.enrollSetupKey(FAKE_KEY_PIN)).rejects.toThrow('not-found');
    expect((await key.getSecurityKey()).keys).toHaveLength(0);
  });

  it('keeps the keys of this device only after the pairing', async () => {
    const { backend, user, key } = setup();
    await keyPreselected();
    await user.click(screen.getByRole('radio', { name: 'Nur dieses Gerät schützen' }));
    await fill(user);
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    await screen.findByText('Gewählter Weg: Nur dieses Gerät schützen');
    await enrol(user);
    await screen.findByText(SECOND);
    await user.click(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' }));
    await screen.findByText(FAKE_PAIRING_CODE);
    await waitFor(() => {
      expect(() => {
        backend.approvePairing();
      }).not.toThrow();
    });
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    const status = await key.getSecurityKey();
    expect(status.keys[0]).toMatchObject({ deviceOnly: true, authority: false });
    expect(status.authorityPending).toBe(false);
  });

  it('reports a refused start, a failed rendezvous and a failed wait, and cancels with the keys shown', async () => {
    const { backend, user, account } = setup();
    await keyPreselected();
    await fill(user);
    account.fail = 'rp-mismatch';
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    expect((await screen.findByRole('alert')).textContent).toContain('andere Passkey-RP-ID');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel');
    expect(screen.queryByRole('alert')).toBeNull();

    // Cancelled with the keys shown: back to the form, which kept its values.
    const cancel = vi.spyOn(account, 'cancelSetup');
    await user.click(screen.getByRole('button', { name: 'Abbrechen' }));
    expect(cancel).toHaveBeenCalledOnce();
    expect(await screen.findByRole('button', { name: 'Weiter zum Schlüssel' })).toBeTruthy();
    expect(screen.getByLabelText<HTMLInputElement>('Konto').value).toBe('carol');
    await expect(account.startKeyPairing()).rejects.toThrow('not-found');

    // The rendezvous fails: the keys stay, the step says why.
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel');
    await enrol(user);
    await screen.findByText(SECOND);
    account.fail = 'unavailable';
    await user.click(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    expect(keyItems()).toHaveLength(1);

    // The wait fails: back to the form with the failure.
    vi.spyOn(backend, 'awaitPairing').mockRejectedValue(new BackendError('unavailable'));
    await user.click(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' }));
    await waitFor(() => {
      expect(screen.getByRole('alert').textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
    // The form is new: the key is preselected again once the key status is loaded.
    expect(await screen.findByRole('button', { name: 'Weiter zum Schlüssel' })).toBeTruthy();
  });
});

describe('recovery with a security key (spec/05 §1.1 last paragraph, §4, OI-282)', () => {
  it('anchors the keys after the fingerprint, then takes the code and opens the vault unconfirmed', async () => {
    const { backend, user, account, key } = setup();
    await user.click(await screen.findByRole('button', { name: 'Wiederherstellen' }));
    await keyPreselected();
    expect(screen.getByText(RECOVER_HINT)).toBeTruthy();
    await fill(user);
    await expectAccessible();
    await user.click(screen.getByRole('button', { name: 'Konto suchen' }));
    expect(await screen.findByText('HX7Q-2MPA-91KD-F3RT-ZW8C')).toBeTruthy();
    const withKeys = vi.spyOn(account, 'recoverWithKeys');
    await user.click(screen.getByRole('button', { name: 'Ja, er stimmt' }));
    expect(await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel')).toBeTruthy();
    expect(withKeys).toHaveBeenCalledWith(false);
    expect(screen.queryByText('HX7Q-2MPA-91KD-F3RT-ZW8C')).toBeNull();
    await enrol(user);
    await screen.findByText(SECOND);
    key.nextConfirmed = true;
    await enrol(user, 'Zweiten Schlüssel einrichten');
    await waitFor(() => {
      expect(keyItems()).toHaveLength(2);
    });
    await expectAccessible();
    await user.click(screen.getByRole('button', { name: 'Weiter zum Wiederherstellungscode' }));
    const field = await screen.findByLabelText('Wiederherstellungscode');
    await user.type(field, 'falsch');
    await user.click(screen.getByRole('button', { name: 'Mit diesem Code wiederherstellen' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Die Eingaben sind unvollständig oder ungültig.');
    expect(screen.getByLabelText('Wiederherstellungscode')).toBeTruthy();
    await user.type(field, FAKE_RECOVERY_CODE);
    await user.click(screen.getByRole('button', { name: 'Mit diesem Code wiederherstellen' }));
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    expect((await backend.getSyncStatus()).device).toBe('unconfirmed');
    const status = await key.getSecurityKey();
    expect(status.keys).toHaveLength(2);
    expect(status.keyStoreCopy).toBe(false);
  });

  it('protects only this device, reports a refused switch, cancels with the keys shown and restarts a dropped recovery', async () => {
    const { user, account, key } = setup();
    await user.click(await screen.findByRole('button', { name: 'Wiederherstellen' }));
    await keyPreselected();
    await user.click(screen.getByRole('radio', { name: 'Nur dieses Gerät schützen' }));
    expect(screen.queryByText(RECOVER_HINT)).toBeNull();
    await fill(user);
    await user.click(screen.getByRole('button', { name: 'Konto suchen' }));
    await screen.findByText('HX7Q-2MPA-91KD-F3RT-ZW8C');
    account.fail = 'unavailable';
    await user.click(screen.getByRole('button', { name: 'Ja, er stimmt' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    expect(screen.getByRole('button', { name: 'Ja, er stimmt' })).toBeTruthy();
    const withKeys = vi.spyOn(account, 'recoverWithKeys');
    await user.click(screen.getByRole('button', { name: 'Ja, er stimmt' }));
    expect(await screen.findByText('Gewählter Weg: Nur dieses Gerät schützen')).toBeTruthy();
    expect(withKeys).toHaveBeenCalledWith(true);

    const cancel = vi.spyOn(account, 'cancelSetup');
    await user.click(screen.getByRole('button', { name: 'Abbrechen' }));
    expect(cancel).toHaveBeenCalledOnce();
    expect(await screen.findByRole('button', { name: 'Konto suchen' })).toBeTruthy();
    expect(screen.getByLabelText<HTMLInputElement>('Konto').value).toBe('carol');

    await user.click(screen.getByRole('button', { name: 'Konto suchen' }));
    await user.click(await screen.findByRole('button', { name: 'Ja, er stimmt' }));
    await screen.findByText('Gewählter Weg: Nur dieses Gerät schützen');
    await enrol(user);
    await screen.findByText(SECOND);
    await user.click(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' }));
    await user.type(await screen.findByLabelText('Wiederherstellungscode'), FAKE_RECOVERY_CODE);
    account.fail = 'not-found';
    await user.click(screen.getByRole('button', { name: 'Mit diesem Code wiederherstellen' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Nicht gefunden. Vielleicht wurde der Eintrag gelöscht.');
    expect(screen.getByRole('button', { name: 'Konto suchen' })).toBeTruthy();
    expect((await key.getSecurityKey()).keys).toHaveLength(0);
  });

  it('takes the code at once when the key store is chosen', async () => {
    const { user, account } = setup();
    await user.click(await screen.findByRole('button', { name: 'Wiederherstellen' }));
    await keyPreselected();
    await user.click(screen.getByRole('radio', { name: 'Mit dem Schlüsselspeicher des Systems' }));
    await fill(user);
    await user.click(screen.getByRole('button', { name: 'Konto suchen' }));
    const withKeys = vi.spyOn(account, 'recoverWithKeys');
    await user.click(await screen.findByRole('button', { name: 'Ja, er stimmt' }));
    expect(screen.getByLabelText('Wiederherstellungscode')).toBeTruthy();
    expect(withKeys).not.toHaveBeenCalled();
  });
});

describe('setup without a key store (07 KS-14g)', () => {
  it('offers every way with security keys only', async () => {
    const { backend, user, account, key } = setup({ keyStore: null });
    // The loading frame has the same title: wait for the form.
    expect(await screen.findByText(KEYS_ONLY)).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Dieses Gerät einrichten' })).toBeTruthy();
    await keyPreselected();
    expect(screen.queryByRole('radio', { name: 'Mit dem Schlüsselspeicher des Systems' })).toBeNull();
    await expectAccessible();
    await fill(user);
    const begin = vi.spyOn(account, 'beginKeyPairing');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel');
    expect(begin).toHaveBeenCalledWith(expect.objectContaining({ handle: 'carol' }), false);
    await enrol(user);
    await screen.findByText(SECOND);
    await user.click(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' }));
    expect(await screen.findByText(FAKE_PAIRING_CODE)).toBeTruthy();
    await waitFor(() => {
      expect(() => {
        backend.approvePairing();
      }).not.toThrow();
    });
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    expect((await key.getSecurityKey()).keys).toHaveLength(1);
  });

  it('recovers and creates with security keys only', async () => {
    const { user } = setup({ keyStore: null });
    await user.click(await screen.findByRole('button', { name: 'Wiederherstellen' }));
    expect(screen.getByRole('heading', { name: 'Konto wiederherstellen' })).toBeTruthy();
    expect(screen.getByText(KEYS_ONLY)).toBeTruthy();
    await keyPreselected();
    expect(screen.queryByRole('radio', { name: 'Mit dem Schlüsselspeicher des Systems' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Neues Konto' }));
    expect(screen.getByRole('heading', { name: 'Neues Konto anlegen' })).toBeTruthy();
    expect(screen.getByText(KEYS_ONLY)).toBeTruthy();
  });
});

describe('FakeAccount with keys for pairing and recovery', () => {
  const pairing = { server: 'https://x', handle: 'h', deviceName: 'd', rpId: '' };
  const recovery = { server: 'https://x', handle: 'h', deviceName: 'd', rpId: '' };

  it('refuses what the backend refuses', async () => {
    const { account } = setup();
    await expect(account.startKeyPairing()).rejects.toThrow('not-found');
    await expect(account.recoverWithKeys(false)).rejects.toThrow('not-found');
    await expect(account.beginKeyPairing({ ...pairing, rpId: 'not an rp id' }, false)).rejects.toThrow('invalid');
    await account.beginKeyPairing(pairing, false);
    await expect(account.finishKeySetup()).rejects.toThrow('not-found');
    await expect(account.startKeyPairing()).rejects.toThrow('invalid');
    await account.enrollSetupKey(FAKE_KEY_PIN);
    await account.startKeyPairing();
    await expect(account.enrollSetupKey(FAKE_KEY_PIN)).rejects.toThrow('not-found');
    await expect(account.startKeyPairing()).rejects.toThrow('not-found');
  });

  it('refuses a recovery without a key, and without keys and a key store', async () => {
    const { account } = setup();
    await account.startRecovery(recovery);
    await expect(account.startKeyPairing()).rejects.toThrow('not-found');
    await account.recoverWithKeys(false);
    await expect(account.finishRecovery(FAKE_RECOVERY_CODE)).rejects.toThrow('invalid');

    const plain = new FakeBackend({ setup: 'new', keyStore: null, securityKey: 'available' }).account as FakeAccount;
    await plain.startRecovery(recovery);
    await expect(plain.finishRecovery(FAKE_RECOVERY_CODE)).rejects.toThrow('unavailable');

    const none = new FakeBackend({ setup: 'new', keyStore: null }).account as FakeAccount;
    await expect(none.startRecovery(recovery)).rejects.toThrow('unavailable');
    const noKeys = new FakeBackend({ setup: 'new' }).account as FakeAccount;
    await noKeys.startRecovery(recovery);
    await expect(noKeys.recoverWithKeys(false)).rejects.toThrow('unavailable');
    await expect(noKeys.beginKeyPairing(pairing, false)).rejects.toThrow('unavailable');
  });
});
