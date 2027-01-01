import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { FakeBackend, type FakeOptions } from '../backend/fake';
import { FAKE_RECOVERY_CODE } from '../backend/fake-account';
import { FAKE_TPM_PIN } from '../backend/fake-tpm';
import { BackendError } from '../backend/types';
import { expectAccessible, findInDom } from '../test/helpers';
import { newPin } from './TpmPin';

const TPM = 'Mit dem TPM-Chip dieses Computers und einer PIN';
const PIN = 'blaues-boot';

function setup(options: FakeOptions = {}) {
  const backend = new FakeBackend({ setup: 'new', info: { preview: false }, tpm: {}, ...options });
  const user = userEvent.setup();
  render(<App backend={backend} />);
  return { backend, user };
}

type User = ReturnType<typeof userEvent.setup>;

async function fill(user: User, mode: string) {
  await user.click(await screen.findByRole('button', { name: mode }));
  await user.type(screen.getByLabelText('Server'), 'https://vault.example.org');
  await user.type(screen.getByLabelText('Konto'), 'alice');
  await user.click(await screen.findByRole('radio', { name: TPM }));
}

async function choosePin(user: User) {
  await user.type(screen.getByLabelText('Neue PIN'), PIN);
  await user.type(screen.getByLabelText('PIN wiederholen'), PIN);
}

const button = (name: string) => screen.getByRole<HTMLButtonElement>('button', { name });

describe('setup with the TPM', () => {
  it('asks for a new PIN twice, pairs with it and unlocks with it', async () => {
    const { backend, user } = setup();
    const start = vi.spyOn(backend, 'startPairing');
    await user.click(await screen.findByRole('button', { name: 'Koppeln' }));
    const ways = await screen.findAllByRole<HTMLInputElement>('radio');
    expect(ways.map((w) => [w.value, w.checked])).toEqual([
      ['system', true],
      ['tpm', false],
    ]);
    await fill(user, 'Koppeln');
    expect(screen.getByText(/Der Geräteschlüssel lässt sich nur mit diesem Computer/)).toBeTruthy();
    expect(screen.queryByText(/Nimm eine lange PIN/)).toBeNull();
    await expectAccessible();
    expect(button('Kopplung starten').disabled).toBe(true);
    await user.type(screen.getByLabelText('Neue PIN'), 'kurz!');
    await user.type(screen.getByLabelText('PIN wiederholen'), 'kurz!');
    expect(button('Kopplung starten').disabled).toBe(true);
    await user.clear(screen.getByLabelText('PIN wiederholen'));
    await user.clear(screen.getByLabelText('Neue PIN'));
    await user.type(screen.getByLabelText('Neue PIN'), PIN);
    expect(screen.queryByText('Die beiden PINs sind verschieden.')).toBeNull();
    await user.type(screen.getByLabelText('PIN wiederholen'), 'blaue');
    expect(screen.getByText('Die beiden PINs sind verschieden.')).toBeTruthy();
    expect(button('Kopplung starten').disabled).toBe(true);
    await user.type(screen.getByLabelText('PIN wiederholen'), 's-boot');
    await user.click(button('Kopplung starten'));
    expect(start).toHaveBeenCalledWith(expect.objectContaining({ tpmPin: PIN }));
    await screen.findByRole('heading', { name: 'Kopplungscode' });
    await waitFor(() => {
      expect(() => {
        backend.approvePairing();
      }).not.toThrow();
    });
    await screen.findByRole('heading', { name: 'Alle Einträge' });
    await backend.lock();
    await user.type(await screen.findByLabelText('PIN für den TPM-Chip'), `${PIN}{Enter}`);
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
  });

  it('sends no PIN for another way, whatever was typed', async () => {
    const { backend, user } = setup();
    const start = vi.spyOn(backend, 'startPairing');
    await fill(user, 'Koppeln');
    await choosePin(user);
    await user.click(screen.getByRole('radio', { name: 'Mit dem Schlüsselspeicher des Systems' }));
    await user.click(button('Kopplung starten'));
    expect(start.mock.calls[0]?.[0]).not.toHaveProperty('tpmPin');
  });

  it('creates an account with it', async () => {
    const { backend, user } = setup({ securityKey: 'available', tpm: { limited: false, minPin: 10 } });
    await fill(user, 'Neues Konto');
    expect(screen.getAllByRole('radio')).toHaveLength(4);
    expect(screen.getByText(/Nimm eine lange PIN/)).toBeTruthy();
    expect(screen.getByText(/Mindestens 10 Zeichen/)).toBeTruthy();
    await user.type(screen.getByLabelText('Einladungstoken (vom Betreiber)'), 'invite');
    await choosePin(user);
    await user.click(button('Weiter zu den Codes'));
    await screen.findByRole('list', { name: 'Codes' });
    expect((await backend.getSetup()).keyStore).toBe('tpm2');
  });

  it('recovers with it where the system has no key store', async () => {
    const { backend, user } = setup({ keyStore: null });
    expect(await screen.findByText('Kein Schlüsselspeicher des Systems gefunden.')).toBeTruthy();
    await fill(user, 'Wiederherstellen');
    await choosePin(user);
    await user.click(button('Konto suchen'));
    await user.click(await screen.findByRole('button', { name: 'Ja, er stimmt' }));
    const finish = vi.spyOn(backend.account as NonNullable<typeof backend.account>, 'finishRecovery');
    await user.type(screen.getByLabelText('Wiederherstellungscode'), `${FAKE_RECOVERY_CODE}{Enter}`);
    await screen.findByRole('heading', { name: 'Alle Einträge' });
    expect(finish).toHaveBeenCalledWith(FAKE_RECOVERY_CODE, PIN);
  });

  it('says why the TPM cannot be used and sends nothing then', async () => {
    const { user } = setup({ tpm: { problem: 'tpm-access' } });
    await fill(user, 'Koppeln');
    expect(screen.getByRole('alert').textContent).toContain('sudo usermod -aG tss "$USER"');
    expect(screen.queryByLabelText('Neue PIN')).toBeNull();
    expect(button('Kopplung starten').disabled).toBe(true);
  });

  it('is not offered without a TPM', async () => {
    const { user } = setup({ tpm: { available: false } });
    await user.click(await screen.findByRole('button', { name: 'Koppeln' }));
    expect(await screen.findByText('Dieses Gerät wird mit dem Schlüsselspeicher des Systems geschützt.')).toBeTruthy();
    expect(screen.queryByRole('radio')).toBeNull();
  });

  it('stops without a key store, keys and a TPM', async () => {
    setup({ keyStore: null, tpm: { available: false } });
    expect((await screen.findByRole('alert')).textContent).toContain('Schlüsselspeicher');
  });
});

it('the fake chip refuses a new PIN that is too short, as the core does', async () => {
  const backend = new FakeBackend({ setup: 'new', tpm: {} });
  const request = { server: 'https://x', handle: 'a', deviceName: 'd', rpId: '', tpmPin: 'kurz' };
  await expect(backend.startPairing(request)).rejects.toMatchObject({ code: 'tpm-pin-short' });
});

describe('newPin', () => {
  const tpm = { available: true, problem: null, minPin: 6, limited: true, attemptsLeft: 3 };
  it('counts characters as the core does', () => {
    expect(newPin(tpm, 'a\u0308bcde', 'a\u0308bcde')).toBeNull(); // five with the umlaut composed
    expect(newPin(tpm, '😀😀😀😀😀😀', '😀😀😀😀😀😀')).not.toBeNull();
    expect(newPin(tpm, '😀😀😀', '😀😀😀')).toBeNull();
    expect(newPin({ ...tpm, problem: 'tpm-locked' }, 'abcdef', 'abcdef')).toBeNull();
  });
});

describe('unlock with the TPM', () => {
  const locked = (options: FakeOptions = {}) => setup({ setup: 'ready', keyStore: 'tpm2', ...options });

  it('says how many wrong PINs are left and when the chip locked', async () => {
    const { user } = locked({ tpm: { attemptsLeft: 3 } });
    const field = () => screen.findByLabelText<HTMLInputElement>('PIN für den TPM-Chip');
    const first = await field();
    expect(document.activeElement).toBe(first);
    expect(screen.queryByRole('button', { name: 'Mit Systemanmeldung entsperren' })).toBeNull();
    expect(button('Entsperren').disabled).toBe(true);
    await expectAccessible();
    await user.type(await field(), 'falsch{Enter}');
    expect((await screen.findByRole('alert')).textContent).toBe('Die PIN stimmt nicht. Noch 2 Versuche, dann sperrt der TPM-Chip.');
    expect((await field()).value).toBe('');
    expect(findInDom('falsch').formValue).toBe(false);
    await user.type(await field(), 'falsch{Enter}');
    expect((await screen.findByRole('alert')).textContent).toContain('Noch 1 Versuch,');
    await user.type(await field(), 'falsch{Enter}');
    await screen.findByRole('alert');
    await user.type(await field(), `${FAKE_TPM_PIN}{Enter}`);
    expect((await screen.findByRole('alert')).textContent).toContain('Zu viele falsche PINs');
  });

  it('names the lock that the last wrong PIN brought, and keeps to the error when the state cannot be read', async () => {
    const { backend, user } = locked();
    const tpm = backend.tpm as NonNullable<typeof backend.tpm>;
    const field = () => screen.findByLabelText('PIN für den TPM-Chip');
    const status = vi.spyOn(tpm, 'getTPM').mockResolvedValueOnce({ ...tpm.status, problem: 'tpm-locked' });
    await user.type(await field(), 'falsch{Enter}');
    expect((await screen.findByRole('alert')).textContent).toContain('Zu viele falsche PINs');
    // Nothing but the lock replaces the error: the user chose the TPM already.
    status.mockResolvedValueOnce({ ...tpm.status, problem: 'tpm-unfit' });
    await user.type(await field(), 'falsch{Enter}');
    expect((await screen.findByRole('alert')).textContent).toBe('Die PIN stimmt nicht. Bitte erneut eingeben.');
    status.mockRejectedValueOnce(new Error('gone'));
    await user.type(await field(), 'falsch{Enter}');
    expect((await screen.findByRole('alert')).textContent).toBe('Die PIN stimmt nicht. Bitte erneut eingeben.');
  });

  it('offers the security key beside the PIN', async () => {
    const { user, backend } = locked({ securityKey: { keys: 1, keyStoreCopy: true } });
    expect(await screen.findByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' })).toBeTruthy();
    await user.type(screen.getByLabelText('PIN für den TPM-Chip'), `${FAKE_TPM_PIN}{Enter}`);
    await screen.findByRole('heading', { name: 'Alle Einträge' });
    expect(backend.tpm).toBeDefined();
  });

  it('offers a new client state when that is gone', async () => {
    const { backend, user } = locked();
    vi.spyOn(backend.tpm as NonNullable<typeof backend.tpm>, 'unlockWithPIN').mockRejectedValue(new BackendError('state-missing'));
    await user.type(await screen.findByLabelText('PIN für den TPM-Chip'), `${FAKE_TPM_PIN}{Enter}`);
    expect(await screen.findByRole('button', { name: 'Neu beginnen …' })).toBeTruthy();
  });
});
