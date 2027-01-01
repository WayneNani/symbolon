import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { FakeAccount } from '../backend/fake-account';
import { FakeBackend } from '../backend/fake';
import { sampleData } from '../backend/sample';
import userEvent from '@testing-library/user-event';
import { expectAccessible, findInDom, renderApp, renderWithBackend } from '../test/helpers';
import { useCallback } from 'react';
import { useBackend } from '../backend/context';
import { useAsync } from '../lib/useAsync';
import { RecoveryCodesSection } from './RecoveryCodesCard';

/** The section with the report that the settings load for it. */
function Section() {
  const backend = useBackend();
  return <RecoveryCodesSection report={useAsync(useCallback(() => backend.getSecurityReport(), [backend]))} />;
}

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const card = () => within(screen.getByRole('region', { name: 'Wiederherstellungscodes' }));

async function openCard(prepare: (account: FakeAccount) => void = () => undefined) {
  const app = await renderApp({}, (backend) => {
    prepare(backend.account as FakeAccount);
  });
  await app.user.click(nav().getByRole('button', { name: 'Einstellungen' }));
  await card().findByText('6 von 8 Codes aktiv');
  return { ...app, account: app.backend.account as FakeAccount };
}

/** Confirms the question and returns the sheet dialog. */
async function openSheet(user: Awaited<ReturnType<typeof openCard>>['user']) {
  await user.click(card().getByRole('button', { name: 'Neue Codes erzeugen' }));
  const ask = await screen.findByRole('dialog', { name: 'Neue Wiederherstellungscodes erzeugen?' });
  expect(within(ask).getByText(/Die 6 aktiven Codes werden ungültig/)).toBeTruthy();
  await user.click(within(ask).getByRole('button', { name: 'Erzeugen' }));
  return screen.findByRole('dialog', { name: 'Deine neuen Wiederherstellungscodes' });
}

describe('RecoveryCodesCard', () => {
  it('shows the sheet once, takes a code back and stores the set', async () => {
    const { user, account } = await openCard();
    const sheet = await openSheet(user);
    const codes = within(within(sheet).getByRole('list', { name: 'Codes' })).getAllByRole('listitem');
    expect(codes).toHaveLength(8);
    expect(within(sheet).getByText('symbolon.space')).toBeTruthy();
    expect(within(sheet).getByText('https://vault.example.org')).toBeTruthy();
    expect(within(sheet).getByText('HX7Q-2MPA-91KD-F3RT-ZW8C')).toBeTruthy();
    await expectAccessible();
    const print = vi.spyOn(window, 'print').mockImplementation(() => undefined);
    await user.click(within(sheet).getByRole('button', { name: 'Drucken' }));
    expect(print).toHaveBeenCalledOnce();
    print.mockRestore();
    const first = codes[2]?.textContent ?? '';
    await user.click(within(sheet).getByRole('button', { name: 'Ich habe sie notiert' }));
    expect(findInDom(first).text).toBe(false); // the sheet is gone while the user types
    const field = within(sheet).getByRole('textbox', { name: 'Tippe einen der Codes ein' });
    await expectAccessible();
    await user.type(field, 'falsch');
    await user.click(within(sheet).getByRole('button', { name: 'Codes speichern' }));
    expect(await within(sheet).findByRole('alert')).toHaveProperty('textContent', 'Das ist keiner der Codes. Noch 2 Versuche.');
    expect((field as HTMLInputElement).value).toBe('');
    await user.type(field, first.toLowerCase());
    await user.click(within(sheet).getByRole('button', { name: 'Codes speichern' }));
    expect(await screen.findByText('Neue Wiederherstellungscodes gespeichert; die 6 alten gelten nicht mehr, das Konto hat neue Schlüssel.')).toBeTruthy();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(findInDom(first)).toEqual({ text: false, attribute: false, formValue: false });
    expect(await card().findByText('8 von 8 Codes aktiv')).toBeTruthy();
    expect(account.pendingCodes()).toBeNull();
  });

  it('names no rotation without old codes', async () => {
    const data = sampleData(Date.now());
    data.security.recoveryCodes = { remaining: 0, total: 8 };
    const view = renderWithBackend(<Section />, new FakeBackend({ locked: false, data }));
    const user = userEvent.setup();
    await within(view.container).findByText('0 von 8 Codes aktiv');
    await user.click(screen.getByRole('button', { name: 'Neue Codes erzeugen' }));
    const ask = await screen.findByRole('dialog');
    expect(within(ask).getByText(/Erst wenn du einen davon wieder eintippst/)).toBeTruthy();
    await user.click(within(ask).getByRole('button', { name: 'Erzeugen' }));
    const sheet = await screen.findByRole('dialog', { name: 'Deine neuen Wiederherstellungscodes' });
    const code = within(sheet).getAllByRole('listitem')[0]?.textContent ?? '';
    await user.click(within(sheet).getByRole('button', { name: 'Ich habe sie notiert' }));
    await user.type(within(sheet).getByRole('textbox'), code);
    await user.click(within(sheet).getByRole('button', { name: 'Codes speichern' }));
    expect(await screen.findByText('Neue Wiederherstellungscodes gespeichert.')).toBeTruthy();
    expect(await within(view.container).findByText('8 von 8 Codes aktiv')).toBeTruthy();
  });

  it('discards the set on cancel and after three wrong codes', async () => {
    const { user, account } = await openCard();
    await user.click(card().getByRole('button', { name: 'Neue Codes erzeugen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Abbrechen' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(account.pendingCodes()).toBeNull();
    await expect(account.confirmRecoveryCodes('x')).rejects.toThrow(); // no set
    let sheet = await openSheet(user);
    expect(account.pendingCodes()).toHaveLength(8);
    await user.click(within(sheet).getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(account.pendingCodes()).toBeNull();
    });
    expect(screen.queryByRole('dialog')).toBeNull();
    sheet = await openSheet(user);
    await user.click(within(sheet).getByRole('button', { name: 'Ich habe sie notiert' }));
    const field = within(sheet).getByRole('textbox', { name: 'Tippe einen der Codes ein' });
    for (const left of ['Noch 2 Versuche.', 'Noch 1 Versuch.']) {
      await user.type(field, 'AAAA');
      await user.click(within(sheet).getByRole('button', { name: 'Codes speichern' }));
      expect((await within(sheet).findByRole('alert')).textContent).toContain(left);
    }
    await user.type(field, 'AAAA');
    await user.click(within(sheet).getByRole('button', { name: 'Codes speichern' }));
    expect(await screen.findByText(/Kein Code stimmte; es wurde nichts gespeichert/)).toBeTruthy();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(card().getByText('6 von 8 Codes aktiv')).toBeTruthy();
  });

  it('reports failures and shows nothing without account maintenance', async () => {
    const { user, account } = await openCard();
    account.fail = 'invalid';
    await user.click(card().getByRole('button', { name: 'Neue Codes erzeugen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Erzeugen' }));
    expect(await screen.findByText('Die Eingaben sind unvollständig oder ungültig.')).toBeTruthy();
    expect(screen.queryByRole('dialog', { name: 'Deine neuen Wiederherstellungscodes' })).toBeNull();
    const sheet = await openSheet(user);
    await user.click(within(sheet).getByRole('button', { name: 'Ich habe sie notiert' }));
    account.fail = 'unavailable';
    await user.type(within(sheet).getByRole('textbox'), 'AAAA');
    await user.click(within(sheet).getByRole('button', { name: 'Codes speichern' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    expect(screen.queryByRole('dialog')).toBeNull();
    const empty = renderWithBackend(<Section />, new FakeBackend({ locked: false, account: false }));
    expect(empty.container.textContent).toBe('');
  });

  it('drops the set when the app locks, and the lock wins over a failed load', async () => {
    const { user, account, backend } = await openCard();
    await openSheet(user);
    await backend.lock();
    await expect(account.newRecoveryCodes()).rejects.toThrow();
    expect(account.pendingCodes()).toBeNull();
    await expect(account.confirmRecoveryCodes('x')).rejects.toThrow();
    await expect(account.discardRecoveryCodes()).resolves.toBeUndefined();
    const locked = new FakeBackend({ locked: true });
    await expect((locked.account as FakeAccount).confirmRecoveryCodes('x')).rejects.toThrow();
    const view = renderWithBackend(<Section />, new FakeBackend({ locked: false }));
    (view.backend.account as FakeAccount).fail = null;
    expect(await within(view.container).findByText('6 von 8 Codes aktiv')).toBeTruthy();
  });
});
