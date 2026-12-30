import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import type { FakeAccount } from '../backend/fake-account';
import { FakeBackend, type FakeOptions } from '../backend/fake';
import { FAKE_KEY_PIN, type FakeSecurityKey } from '../backend/fake-securitykey';
import { enrolKey, enterPin, expectAccessible } from '../test/helpers';

type User = ReturnType<typeof userEvent.setup>;

const TAB = 'Mit Schlüssel';
const TITLE = 'Mit Sicherheitsschlüssel anmelden';
const RP_ID = 'Passkey-RP-ID (optional)';
const SECOND = 'Steck jetzt deinen zweiten Schlüssel ein.';
const UNKNOWN = 'Dieser Schlüssel ist kein Passkey deines Kontos. Steck einen anderen ein und versuche es erneut.';
const DROPPED = 'Die eingerichteten Schlüssel wurden verworfen. Beginne die Anmeldung neu.';
const UNAVAILABLE = 'Der Dienst ist gerade nicht erreichbar.';
const KEY_HINT = /Sobald ein anderes Gerät dieses bestätigt hat, wird er ein Schlüssel zu deinem Konto/;
const request = { server: 'https://x', handle: 'h', deviceName: 'd', rpId: '' };

function setup(options: FakeOptions = {}) {
  const backend = new FakeBackend({ setup: 'new', info: { preview: false }, securityKey: 'available', ...options });
  const user = userEvent.setup();
  render(<App backend={backend} />);
  return { backend, user, account: backend.account as FakeAccount, key: backend.securityKey as FakeSecurityKey };
}

/** Opens the sign-in with a key and waits until the key is preselected (the key status is loaded). */
async function open(user: User) {
  await user.click(await screen.findByRole('button', { name: TAB }));
  const choice = await screen.findByRole<HTMLInputElement>('radio', { name: 'Mit Sicherheitsschlüssel' });
  await waitFor(() => {
    expect(choice.checked).toBe(true);
  });
}

/** Fills server and account (and the RP ID where given). */
async function fill(user: User, rpId = '') {
  await user.type(screen.getByLabelText('Server'), 'https://vault.example.org');
  await user.type(screen.getByLabelText('Konto'), 'carol');
  if (rpId !== '') {
    await user.type(screen.getByLabelText(RP_ID), rpId);
  }
}

/** Signs in with a key and its PIN. */
async function signIn(user: User, pin = FAKE_KEY_PIN) {
  await user.click(await screen.findByRole('button', { name: 'Anmelden' }));
  await enterPin(user, pin);
}

const keyItems = () => within(screen.getByRole('list', { name: 'Schlüssel für dieses Gerät' })).getAllByRole('listitem');

describe('sign-in with a security key (spec/05 SK-7, OI-282)', () => {
  it('anchors the keys, signs in with a passkey of the account and opens the vault unconfirmed', async () => {
    const { backend, user, account, key } = setup();
    await open(user);
    expect(screen.getByRole('heading', { name: TITLE })).toBeTruthy();
    expect(screen.getByRole('button', { name: TAB, pressed: true })).toBeTruthy();
    expect(screen.getByText(/bis du es auf einem anderen Gerät bestätigst/)).toBeTruthy();
    expect(screen.getByText(KEY_HINT)).toBeTruthy();
    // The keys are the only way: the device joins with them.
    expect(screen.queryByRole('radio', { name: 'Mit dem Schlüsselspeicher des Systems' })).toBeNull();
    expect(screen.getByRole('radio', { name: 'Nur dieses Gerät schützen' })).toBeTruthy();
    await expectAccessible();
    await fill(user, 'passkey.example.org');
    const begin = vi.spyOn(account, 'beginKeySignIn');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    expect(await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel')).toBeTruthy();
    expect(begin).toHaveBeenCalledWith(
      { server: 'https://vault.example.org', handle: 'carol', deviceName: 'Desktop', rpId: 'passkey.example.org' },
      false,
    );
    await enrolKey(user);
    await screen.findByText(SECOND);
    key.nextConfirmed = true;
    await enrolKey(user, 'Zweiten Schlüssel einrichten');
    await waitFor(() => {
      expect(keyItems()).toHaveLength(2);
    });

    // The sign-in asks for the PIN of the key that is a passkey of the account.
    await user.click(screen.getByRole('button', { name: 'Weiter zur Anmeldung' }));
    expect(document.activeElement).toBe(await screen.findByRole('button', { name: 'Anmelden' }));
    expect(screen.getByText('Schritt 2 von 2: Anmelden')).toBeTruthy();
    expect(screen.getByText(/Danach ist dieses Gerät unbestätigt: Bestätige es auf einem anderen Gerät/)).toBeTruthy();
    expect(screen.queryByRole('list', { name: 'Schlüssel für dieses Gerät' })).toBeNull();
    await expectAccessible();

    // A key that is no passkey of the account: the keys stay, another key can try.
    key.fail = 'security-key-unknown';
    const finish = vi.spyOn(account, 'finishKeySignIn');
    await user.click(screen.getByRole('button', { name: 'Anmelden' }));
    expect((await screen.findByRole('alert')).textContent).toBe(UNKNOWN);
    expect(finish).toHaveBeenLastCalledWith('');

    // A refused PIN: the dialog asks again. Closing it stops the sign-in.
    await signIn(user, '0000');
    const again = within(await screen.findByRole('dialog', { name: 'PIN deines Sicherheitsschlüssels' }));
    expect((await again.findByRole('alert')).textContent).toContain('Die PIN stimmt nicht');
    expect(document.activeElement).toBe(again.getByLabelText('PIN'));
    await user.click(again.getByRole('button', { name: 'Abbrechen' }));

    // Back to the keys and on again.
    await user.click(screen.getByRole('button', { name: 'Zurück zu den Schlüsseln' }));
    expect(keyItems()).toHaveLength(2);
    expect(screen.queryByRole('alert')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Weiter zur Anmeldung' }));
    expect(screen.queryByRole('alert')).toBeNull();
    await signIn(user);
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    expect((await backend.getSyncStatus()).device).toBe('unconfirmed');
    const status = await key.getSecurityKey();
    expect(status.keys).toHaveLength(2);
    expect(status.keyStoreCopy).toBe(false);
    // After the confirmation (KS-13b) the app offers the keys as keys to the account.
    expect(status.authorityPending).toBe(true);
  });

  it('protects only this device, keeps the keys while the server is unreachable and drops them when it lies', async () => {
    const { user, account, key } = setup();
    await open(user);
    await user.click(screen.getByRole('radio', { name: 'Nur dieses Gerät schützen' }));
    expect(screen.queryByText(KEY_HINT)).toBeNull();
    await fill(user);
    const begin = vi.spyOn(account, 'beginKeySignIn');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    expect(await screen.findByText('Gewählter Weg: Nur dieses Gerät schützen')).toBeTruthy();
    expect(begin).toHaveBeenCalledWith(expect.objectContaining({ handle: 'carol', rpId: '' }), true);
    await enrolKey(user);
    await screen.findByText(SECOND);
    await user.click(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' }));

    account.signInServer = 'unavailable';
    await signIn(user);
    expect((await screen.findByRole('alert')).textContent).toBe(UNAVAILABLE);
    expect(screen.getByRole('button', { name: 'Anmelden' })).toBeTruthy();

    // 05 SK-7, LC-2: the server named a credential the log does not list. The keys are gone; the sign-in begins anew.
    account.signInServer = 'integrity';
    const cancel = vi.spyOn(account, 'cancelSetup');
    await signIn(user);
    expect(await screen.findByText(DROPPED)).toBeTruthy();
    expect(screen.getAllByRole('alert').map((a) => a.textContent)).toEqual([
      expect.stringContaining('Die Prüfung ist fehlgeschlagen'),
      DROPPED,
    ]);
    expect(cancel).toHaveBeenCalledOnce();
    expect(screen.getByRole('button', { name: 'Weiter zum Schlüssel' })).toBeTruthy();
    expect(screen.getByLabelText<HTMLInputElement>('Konto').value).toBe('carol');
    await expect(account.enrollSetupKey(FAKE_KEY_PIN)).rejects.toThrow('not-found');
    expect((await key.getSecurityKey()).keys).toHaveLength(0);

    // A new start clears the report.
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    await screen.findByText('Gewählter Weg: Nur dieses Gerät schützen');
    expect(screen.queryByText(DROPPED)).toBeNull();
  });

  it('reports a refused start, waits for the touch and cancels from the keys and from the sign-in', async () => {
    const { user, account, key } = setup();
    await open(user);
    await fill(user);
    account.fail = 'rp-mismatch';
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    expect((await screen.findByRole('alert')).textContent).toContain('andere Passkey-RP-ID');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel');
    expect(screen.queryByRole('alert')).toBeNull();

    const cancel = vi.spyOn(account, 'cancelSetup');
    await user.click(screen.getByRole('button', { name: 'Abbrechen' }));
    expect(cancel).toHaveBeenCalledOnce();
    expect(await screen.findByRole('button', { name: 'Weiter zum Schlüssel' })).toBeTruthy();
    await expect(account.finishKeySignIn(FAKE_KEY_PIN)).rejects.toThrow('not-found');

    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel');
    await enrolKey(user);
    await screen.findByText(SECOND);
    await user.click(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' }));
    // While the key waits for its touch, nothing else can be started.
    vi.spyOn(account, 'finishKeySignIn').mockReturnValueOnce(new Promise(() => undefined));
    await user.click(await screen.findByRole('button', { name: 'Anmelden' }));
    expect(await screen.findByText('Der Schlüssel wird angesprochen …')).toBeTruthy();
    act(() => {
      key.touch(1);
    });
    expect(screen.getByText('Berühre den Sicherheitsschlüssel …')).toBeTruthy();
    expect(screen.queryByText(/^Berührung 1/)).toBeNull(); // there is only one
    act(() => {
      key.touch(0);
    });
    expect(screen.getByText('Der Schlüssel ist fertig, Symbolon macht weiter …')).toBeTruthy();
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Zurück zu den Schlüsseln' }).disabled).toBe(true);
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Abbrechen' }).disabled).toBe(true);
  });

  it('cancels from the sign-in and reports a sign-in that ran out', async () => {
    const { user, account, key } = setup();
    await open(user);
    await fill(user);
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel');
    await enrolKey(user);
    await screen.findByText(SECOND);
    await user.click(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' }));
    const cancel = vi.spyOn(account, 'cancelSetup');
    await user.click(await screen.findByRole('button', { name: 'Abbrechen' }));
    expect(cancel).toHaveBeenCalledOnce();
    expect(await screen.findByRole('button', { name: 'Weiter zum Schlüssel' })).toBeTruthy();

    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel');
    key.nextConfirmed = true;
    await enrolKey(user);
    await screen.findByText(SECOND);
    await user.click(screen.getByRole('button', { name: 'Weiter mit einem Schlüssel' }));
    account.fail = 'not-found';
    await user.click(await screen.findByRole('button', { name: 'Anmelden' }));
    expect(await screen.findByText(DROPPED)).toBeTruthy();
    expect(screen.getAllByRole('alert')[0]?.textContent).toBe('Nicht gefunden. Vielleicht wurde der Eintrag gelöscht.');
  });

  it('says that the account has no key to sign in with before any touch, and leads to the pairing', async () => {
    const { user, account } = setup();
    await open(user);
    await fill(user);
    account.accountKey = false;
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    expect((await screen.findByRole('alert')).textContent).toContain('Dein Konto hat noch keinen Sicherheitsschlüssel zum Anmelden.');
    await expectAccessible();
    await user.click(screen.getByRole('button', { name: 'Anderes Konto eingeben' }));
    await user.click(await screen.findByRole('button', { name: 'Weiter zum Schlüssel' }));
    await user.click(await screen.findByRole('button', { name: 'Stattdessen koppeln' }));
    expect(screen.getByRole('button', { name: 'Koppeln', pressed: true })).toBeTruthy();
  });

  it('is offered without a key store', async () => {
    setup({ keyStore: null });
    const tab = await screen.findByRole('button', { name: TAB });
    await userEvent.setup().click(tab);
    expect(screen.getByRole('heading', { name: TITLE })).toBeTruthy();
    expect(
      screen.getByText('Kein Schlüsselspeicher des Systems gefunden. Du kannst dieses Gerät nur mit einem Sicherheitsschlüssel schützen.'),
    ).toBeTruthy();
  });

  it('is not offered where the app reaches no security keys', async () => {
    render(<App backend={new FakeBackend({ setup: 'new', info: { preview: false } })} />);
    expect(await screen.findByRole('button', { name: 'Wiederherstellen' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: TAB })).toBeNull();
  });
});

describe('FakeAccount sign-in with a key', () => {
  it('refuses what the backend refuses', async () => {
    const { account } = setup();
    await expect(account.finishKeySignIn(FAKE_KEY_PIN)).rejects.toThrow('not-found');
    await expect(account.beginKeySignIn({ ...request, rpId: 'not an rp id' }, false)).rejects.toThrow('invalid');
    await account.beginKeySignIn(request, false);
    await expect(account.finishKeySetup()).rejects.toThrow('not-found');
    await expect(account.startKeyPairing()).rejects.toThrow('not-found');
    await expect(account.finishKeySignIn(FAKE_KEY_PIN)).rejects.toThrow('invalid');
    await account.enrollSetupKey(FAKE_KEY_PIN);
    await expect(account.nameSetupKey('nope', 'x')).rejects.toThrow('not-found');
    await expect(account.finishKeySignIn('')).rejects.toThrow('pin-required');
    account.fail = 'unavailable';
    await expect(account.finishKeySignIn(FAKE_KEY_PIN)).rejects.toThrow('unavailable');
    await account.finishKeySignIn(FAKE_KEY_PIN);
    await expect(account.finishKeySignIn(FAKE_KEY_PIN)).rejects.toThrow('not-found');

    const noKeys = new FakeBackend({ setup: 'new' }).account as FakeAccount;
    await expect(noKeys.beginKeySignIn(request, false)).rejects.toThrow('unavailable');
  });
});
