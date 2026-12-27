import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { FAKE_RECOVERY_CODE, type FakeAccount } from '../backend/fake-account';
import { FakeBackend } from '../backend/fake';
import { expectAccessible, findInDom } from '../test/helpers';

type User = ReturnType<typeof userEvent.setup>;

function setup(options: { account?: boolean } = {}) {
  const backend = new FakeBackend({
    setup: 'new',
    info: { preview: false },
    ...options,
  });
  const user = userEvent.setup();
  render(<App backend={backend} />);
  return { backend, user, account: backend.account as FakeAccount };
}

async function fill(user: User, prefix: 'Neues Konto' | 'Wiederherstellen', rpId = '') {
  await user.click(await screen.findByRole('button', { name: prefix }));
  await user.type(screen.getByLabelText('Server'), 'https://vault.example.org');
  await user.type(screen.getByLabelText('Konto'), 'carol');
  if (rpId !== '') {
    await user.type(screen.getByLabelText('Passkey-RP-ID (optional)'), rpId);
  }
}

describe('CreateAccountFlow', () => {
  it('creates an account after a code was typed back and opens the vault', async () => {
    const { user, account } = setup();
    await fill(user, 'Neues Konto', 'passkey.example.org');
    expect(screen.getByRole('heading', { name: 'Neues Konto anlegen' })).toBeTruthy();
    await user.type(screen.getByLabelText('Einladungstoken (vom Betreiber)'), 'invite-1');
    await expectAccessible();
    const start = vi.spyOn(account, 'startAccount');
    await user.click(screen.getByRole('button', { name: 'Weiter zu den Codes' }));
    expect(start).toHaveBeenCalledWith({
      server: 'https://vault.example.org',
      handle: 'carol',
      deviceName: 'Desktop',
      rpId: 'passkey.example.org',
      invite: 'invite-1',
    });
    const codes = within(await screen.findByRole('list', { name: 'Codes' })).getAllByRole('listitem');
    expect(codes).toHaveLength(8);
    expect(screen.getByText('passkey.example.org')).toBeTruthy();
    await expectAccessible();
    const print = vi.spyOn(window, 'print').mockImplementation(() => undefined);
    await user.click(screen.getByRole('button', { name: 'Drucken' }));
    expect(print).toHaveBeenCalledOnce();
    print.mockRestore();
    const code = codes[4]?.textContent ?? '';
    await user.click(screen.getByRole('button', { name: 'Ich habe sie notiert' }));
    expect(findInDom(code).text).toBe(false);
    await user.type(screen.getByRole('textbox', { name: 'Tippe einen der Codes ein' }), 'falsch');
    await user.click(screen.getByRole('button', { name: 'Codes speichern' }));
    expect((await screen.findByRole('alert')).textContent).toContain('Noch 2 Versuche');
    await user.type(screen.getByRole('textbox', { name: 'Tippe einen der Codes ein' }), code);
    await user.click(screen.getByRole('button', { name: 'Codes speichern' }));
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
  });

  it('shows refusals, drops the account after three wrong codes and on cancel', async () => {
    const { user, account } = setup();
    await fill(user, 'Neues Konto');
    await user.type(screen.getByLabelText('Einladungstoken (vom Betreiber)'), 'invite-1');
    account.fail = 'rp-mismatch';
    await user.click(screen.getByRole('button', { name: 'Weiter zu den Codes' }));
    expect((await screen.findByRole('alert')).textContent).toContain('andere Passkey-RP-ID');
    await user.click(screen.getByRole('button', { name: 'Weiter zu den Codes' }));
    await screen.findByRole('list', { name: 'Codes' });
    await user.click(screen.getByRole('button', { name: 'Ich habe sie notiert' }));
    for (let i = 0; i < 3; i++) {
      await user.type(screen.getByRole('textbox', { name: 'Tippe einen der Codes ein' }), 'AAAA');
      await user.click(screen.getByRole('button', { name: 'Codes speichern' }));
      if (i < 2) {
        await screen.findByText(/Noch \d Versuch/);
      }
    }
    expect(await screen.findByText(/es wurde kein Konto angelegt/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Weiter zu den Codes' }));
    await screen.findByRole('list', { name: 'Codes' });
    const cancel = vi.spyOn(account, 'cancelSetup');
    await user.click(screen.getByRole('button', { name: 'Abbrechen' }));
    expect(cancel).toHaveBeenCalledOnce();
    expect(await screen.findByRole('button', { name: 'Weiter zu den Codes' })).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Weiter zu den Codes' }));
    await user.click(await screen.findByRole('button', { name: 'Ich habe sie notiert' }));
    account.fail = 'unavailable';
    await user.type(screen.getByRole('textbox', { name: 'Tippe einen der Codes ein' }), 'AAAA');
    await user.click(screen.getByRole('button', { name: 'Codes speichern' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    expect(screen.getByRole('button', { name: 'Weiter zu den Codes' })).toBeTruthy();
  });

  it('offers only pairing without account maintenance', async () => {
    setup({ account: false });
    expect(await screen.findByRole('heading', { name: 'Dieses Gerät einrichten' })).toBeTruthy();
    expect(
      screen.queryByRole('group', {
        name: 'Wie richtest du dieses Gerät ein?',
      }),
    ).toBeNull();
  });
});

describe('RecoverFlow', () => {
  it('recovers after the fingerprint was compared and opens the vault unconfirmed', async () => {
    const { user, backend } = setup();
    await fill(user, 'Wiederherstellen');
    expect(screen.getByRole('heading', { name: 'Konto wiederherstellen' })).toBeTruthy();
    await expectAccessible();
    await user.click(screen.getByRole('button', { name: 'Konto suchen' }));
    expect(await screen.findByText('HX7Q-2MPA-91KD-F3RT-ZW8C')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Ja, er stimmt' }));
    const field = screen.getByLabelText('Wiederherstellungscode');
    await expectAccessible();
    await user.type(field, 'falsch');
    await user.click(screen.getByRole('button', { name: 'Mit diesem Code wiederherstellen' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Die Eingaben sind unvollständig oder ungültig.');
    expect((field as HTMLInputElement).value).toBe('');
    await user.type(field, FAKE_RECOVERY_CODE);
    await user.click(screen.getByRole('button', { name: 'Mit diesem Code wiederherstellen' }));
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    expect((await backend.getSyncStatus()).device).toBe('unconfirmed');
  });

  it('stops on a foreign fingerprint, a refused start and a dropped recovery', async () => {
    const { user, account } = setup();
    await fill(user, 'Wiederherstellen');
    account.fail = 'not-found';
    await user.click(screen.getByRole('button', { name: 'Konto suchen' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Nicht gefunden. Vielleicht wurde der Eintrag gelöscht.');
    await user.click(screen.getByRole('button', { name: 'Konto suchen' }));
    const cancel = vi.spyOn(account, 'cancelSetup');
    await user.click(await screen.findByRole('button', { name: 'Nein, abbrechen' }));
    expect(cancel).toHaveBeenCalledOnce();
    await user.click(await screen.findByRole('button', { name: 'Konto suchen' }));
    await user.click(await screen.findByRole('button', { name: 'Ja, er stimmt' }));
    account.fail = 'unavailable';
    await user.type(screen.getByLabelText('Wiederherstellungscode'), FAKE_RECOVERY_CODE);
    await user.click(screen.getByRole('button', { name: 'Mit diesem Code wiederherstellen' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    expect(screen.getByRole('button', { name: 'Konto suchen' })).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Konto suchen' }));
    await user.click(await screen.findByRole('button', { name: 'Ja, er stimmt' }));
    await user.click(screen.getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(cancel).toHaveBeenCalledTimes(2);
    });
    expect(await screen.findByRole('button', { name: 'Konto suchen' })).toBeTruthy();
    // The fake refuses what the backend refuses.
    await expect(account.finishRecovery(FAKE_RECOVERY_CODE)).rejects.toThrow();
    await expect(account.confirmAccount('x')).rejects.toThrow();
    await expect(
      account.startRecovery({
        server: 'http://x',
        handle: 'h',
        deviceName: 'd',
        rpId: '',
      }),
    ).rejects.toThrow();
    await expect(
      account.startRecovery({
        server: 'https://x',
        handle: 'h',
        deviceName: 'd',
        rpId: 'Bad',
      }),
    ).rejects.toThrow();
    await expect(
      account.startAccount({
        server: 'https://x',
        handle: 'h',
        deviceName: 'd',
        rpId: '',
        invite: ' ',
      }),
    ).rejects.toThrow();
  });
});
