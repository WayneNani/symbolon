import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { FAKE_CONFIRM_CODE, FAKE_CONFIRM_REQUEST, type FakeAccount } from '../backend/fake-account';
import { FakeBackend } from '../backend/fake';
import { BackendError } from '../backend/types';
import { expectAccessible, renderApp, renderWithBackend } from '../test/helpers';
import { DeviceConfirmSection } from './DeviceConfirmCard';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const card = () => within(screen.getByRole('region', { name: 'Gerätebestätigung' }));

async function openCard(device: 'confirmed' | 'unconfirmed') {
  const app = await renderApp({ sync: { device } });
  await app.user.click(nav().getByRole('button', { name: 'Einstellungen' }));
  await screen.findByRole('region', { name: 'Gerätebestätigung' });
  return { ...app, account: app.backend.account as FakeAccount };
}

describe('DeviceConfirmCard', () => {
  it('confirms this unconfirmed device with a code for another device', async () => {
    const { user, account } = await openCard('unconfirmed');
    await user.click(await card().findByRole('button', { name: 'Bestätigung starten' }));
    expect(await card().findByText(FAKE_CONFIRM_CODE)).toBeTruthy();
    expect(card().getByRole('status').textContent).toBe('Warte auf das andere Gerät …');
    await expectAccessible();
    await waitFor(() => {
      expect(() => {
        account.approveFromOtherDevice();
      }).not.toThrow();
    });
    expect(await screen.findByText('Dieses Gerät ist bestätigt.')).toBeTruthy();
    expect(await card().findByLabelText('Bestätigungscode des anderen Geräts')).toBeTruthy();
  });

  it('cancels a waiting confirmation and reports a failed one', async () => {
    const { user, account } = await openCard('unconfirmed');
    await user.click(await card().findByRole('button', { name: 'Bestätigung starten' }));
    await user.click(await card().findByRole('button', { name: 'Abbrechen' }));
    expect(await card().findByRole('button', { name: 'Bestätigung starten' })).toBeTruthy();
    expect(screen.queryByText('Abgebrochen.')).toBeNull(); // the user knows
    account.fail = 'unavailable';
    await user.click(card().getByRole('button', { name: 'Bestätigung starten' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    await user.click(card().getByRole('button', { name: 'Bestätigung starten' }));
    await card().findByText(FAKE_CONFIRM_CODE);
    await expect(account.awaitConfirmation()).rejects.toThrow(); // a second wait is refused
    expect(() => {
      account.approveFromOtherDevice();
    }).not.toThrow();
    await screen.findByText('Dieses Gerät ist bestätigt.');
    expect(() => {
      account.approveFromOtherDevice();
    }).toThrow();
  });

  it('confirms this device without another one after the history was recognised', async () => {
    const { user, account } = await openCard('unconfirmed');
    await user.click(await card().findByRole('button', { name: 'Kein anderes Gerät mehr …' }));
    const ask = within(await screen.findByRole('dialog', { name: 'Ohne anderes Gerät bestätigen' }));
    const rows = await ask.findAllByRole('listitem');
    expect(rows.map((r) => r.textContent)).toEqual([
      expect.stringMatching(/^LaptopGerät · seit \S+$/),
      expect.stringMatching(/^recovery code \(8 Stück\)Wiederherstellungscode · seit .*hinzugefügt von „Laptop“$/),
      expect.stringMatching(/^TabletGerät · .*Entfernt am /),
      expect.stringMatching(/^Neuer PCGerät · .*hinzugefügt von „recovery code“Dieses Gerät$/),
    ]);
    const send = ask.getByRole<HTMLButtonElement>('button', { name: 'Dieses Gerät bestätigen' });
    expect(send.disabled).toBe(true);
    await expectAccessible();
    // Another state than the one shown is not confirmed: the list comes anew and wants a new yes.
    account.history = { ...account.history, head: 'h2', own: 'unwitnessed', authorities: [{ ...account.history.authorities[0]!, addedAt: null }] };
    await user.click(ask.getByRole('checkbox'));
    await user.click(send);
    expect((await ask.findByRole('alert')).textContent).toMatch(/^Inzwischen gibt es einen neuen Stand/);
    expect(await ask.findByText(/noch kein Zeuge/)).toBeTruthy();
    expect(ask.getAllByRole('listitem').map((r) => r.textContent)).toEqual(['LaptopGerät · seit –']);
    expect(send.disabled).toBe(true);
    account.fail = 'unavailable';
    await user.click(ask.getByRole('checkbox'));
    await user.click(send);
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    await user.click(send);
    expect(await screen.findByText('Dieses Gerät ist bestätigt.')).toBeTruthy();
    expect(await card().findByLabelText('Bestätigungscode des anderen Geräts')).toBeTruthy();
  });

  it.each([
    ['unknown', /nicht prüfbar/],
    ['contradicted', /widerspricht dem Server/],
  ] as const)('does not confirm a history that is %s', async (own, text) => {
    const { user, account } = await openCard('unconfirmed');
    account.history = { ...account.history, own };
    await user.click(await card().findByRole('button', { name: 'Kein anderes Gerät mehr …' }));
    const ask = within(await screen.findByRole('dialog'));
    expect(await ask.findByText(text)).toBeTruthy();
    expect(ask.queryByRole('checkbox')).toBeNull();
    expect(ask.getByRole<HTMLButtonElement>('button', { name: 'Dieses Gerät bestätigen' }).disabled).toBe(true);
    await user.click(ask.getByRole('button', { name: 'Abbrechen' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('confirms another device after showing who asks', async () => {
    const { user, account } = await openCard('confirmed');
    const field = card().getByLabelText('Bestätigungscode des anderen Geräts');
    await expectAccessible();
    await user.type(field, 'falsch');
    await user.click(card().getByRole('button', { name: 'Prüfen' }));
    expect(await screen.findByText('Nicht gefunden. Vielleicht wurde der Eintrag gelöscht.')).toBeTruthy();
    await user.clear(field);
    await user.type(field, FAKE_CONFIRM_CODE.toLowerCase());
    await user.click(card().getByRole('button', { name: 'Prüfen' }));
    const ask = await screen.findByRole('dialog', {
      name: '„Tablet“ bestätigen?',
    });
    expect(within(ask).getByText(/hinzugefügt von „recovery code“ \(Wiederherstellungscode\)/)).toBeTruthy();
    await expectAccessible();
    await user.click(within(ask).getByRole('button', { name: 'Abbrechen' }));
    expect(account.approved).toEqual([]);
    await user.click(card().getByRole('button', { name: 'Prüfen' }));
    await user.click(
      within(await screen.findByRole('dialog')).getByRole('button', {
        name: 'Bestätigen',
      }),
    );
    expect(await screen.findByText('„Tablet“ ist bestätigt.')).toBeTruthy();
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    // The used code is gone, and there is nothing to check.
    expect((field as HTMLInputElement).value).toBe('');
    const check = card().getByRole<HTMLButtonElement>('button', { name: 'Prüfen' });
    expect(check.disabled).toBe(true);
    await user.type(field, '  ');
    expect(check.disabled).toBe(true);
    expect(account.approved).toEqual([FAKE_CONFIRM_REQUEST.deviceId]);
    await expect(account.approveConfirmation(FAKE_CONFIRM_CODE, 'other')).rejects.toThrow();
    await expect(account.approveConfirmation('x', FAKE_CONFIRM_REQUEST.deviceId)).rejects.toThrow();
  });

  it('reports a failed wait and ignores one after the card is gone', async () => {
    const { user, account, unmount } = await openCard('unconfirmed');
    const wait = vi.spyOn(account, 'awaitConfirmation').mockRejectedValueOnce(new BackendError('not-found'));
    await user.click(await card().findByRole('button', { name: 'Bestätigung starten' }));
    expect(await screen.findByText('Nicht gefunden. Vielleicht wurde der Eintrag gelöscht.')).toBeTruthy();
    expect(await card().findByRole('button', { name: 'Bestätigung starten' })).toBeTruthy();
    wait.mockRestore();
    await user.click(card().getByRole('button', { name: 'Bestätigung starten' }));
    await card().findByText(FAKE_CONFIRM_CODE);
    unmount();
    await account.cancelConfirmation();
    // Setup calls on a device that exists are refused.
    await expect(account.startRecovery({ server: 'https://x', handle: 'h', deviceName: 'd', rpId: '' })).rejects.toThrow();
  });

  it('shows nothing without account maintenance and a failed load with a retry', async () => {
    const empty = renderWithBackend(<DeviceConfirmSection />, new FakeBackend({ locked: false, account: false }));
    expect(empty.container.textContent).toBe('');
    const backend = new FakeBackend({ locked: false });
    backend.setFailure('getSyncStatus', 'unavailable');
    const view = renderWithBackend(<DeviceConfirmSection />, backend);
    const retry = await within(view.container).findByRole('button', {
      name: /erneut/i,
    });
    backend.setFailure('getSyncStatus', null);
    retry.click();
    expect(await within(view.container).findByLabelText('Bestätigungscode des anderen Geräts')).toBeTruthy();
    const locked = new FakeBackend({ locked: true });
    await expect((locked.account as FakeAccount).startConfirmation()).rejects.toThrow();
    await expect((locked.account as FakeAccount).cancelConfirmation()).resolves.toBeUndefined();
  });
});
