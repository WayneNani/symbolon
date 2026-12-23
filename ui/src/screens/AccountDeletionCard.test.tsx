import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { expectAccessible, pending, renderApp } from '../test/helpers';

async function openDeletion(...args: Parameters<typeof renderApp>) {
  const app = await renderApp(...args);
  await app.user.click(screen.getByRole('button', { name: 'Einstellungen' }));
  const heading = await screen.findByRole('heading', { name: 'Konto löschen' });
  const card = within(heading.parentElement as HTMLElement);
  await app.user.click(await card.findByRole('button', { name: 'Konto löschen …' }));
  const dialog = within(await screen.findByRole('dialog', { name: 'Konto „alice“ endgültig löschen?' }));
  return { ...app, card, dialog };
}

describe('AccountDeletionCard', () => {
  it('deletes only after the handle was typed and shows the setup afterwards', async () => {
    const { user, dialog } = await openDeletion();
    expect(dialog.getByText(/^Das löscht das Konto bei https:\/\/vault\.example\.org sofort und endgültig/)).toBeTruthy();
    await expectAccessible();
    const confirm = dialog.getByRole('button', { name: 'Endgültig löschen' });
    const input = dialog.getByRole('textbox', { name: 'Zur Bestätigung den Kontonamen „alice“ eingeben' });
    await user.type(input, 'alic');
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    await user.type(input, 'e');
    expect((confirm as HTMLButtonElement).disabled).toBe(false);
    await user.click(confirm);
    expect(await screen.findByRole('heading', { name: 'Dieses Gerät einrichten' })).toBeTruthy();
  });

  it('lists what must be handed over first', async () => {
    const { user, dialog, backend } = await openDeletion();
    const account = backend.account as NonNullable<typeof backend.account>;
    account.blockers = [
      { kind: 'vault', name: 'Familie', members: 2 },
      { kind: 'org', name: 'Team', members: 3 },
    ];
    await user.type(dialog.getByRole('textbox'), 'alice');
    await user.click(dialog.getByRole('button', { name: 'Endgültig löschen' }));
    const alert = within(await dialog.findByRole('alert'));
    expect(alert.getByText('Tresor „Familie“, 2 weitere Mitglieder')).toBeTruthy();
    expect(alert.getByText('Organisation „Team“, 3 weitere Mitglieder')).toBeTruthy();
    await user.click(dialog.getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('says from when a new device may delete the account', async () => {
    const { user, dialog, backend } = await openDeletion();
    (backend.account as NonNullable<typeof backend.account>).allowedFrom = new Date(2026, 11, 24, 9, 30).toISOString();
    await user.type(dialog.getByRole('textbox'), 'alice');
    await user.click(dialog.getByRole('button', { name: 'Endgültig löschen' }));
    const text = (await dialog.findByRole('alert')).textContent;
    expect(text).toContain('Nichts wurde gelöscht.');
    expect(text).toContain('ab 24.12.2026, 09:30');
    await expectAccessible();
  });

  it('says when the local data stays and reports a failure', async () => {
    const { user, dialog, backend } = await openDeletion();
    const account = backend.account as NonNullable<typeof backend.account>;
    account.fail = 'unavailable';
    await user.type(dialog.getByRole('textbox'), 'alice');
    await user.click(dialog.getByRole('button', { name: 'Endgültig löschen' }));
    await waitFor(() => {
      expect(screen.getAllByRole('status').at(-1)?.textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
    account.localLeft = true;
    await user.click(dialog.getByRole('button', { name: 'Endgültig löschen' }));
    expect(await screen.findByRole('heading', { name: 'Dieses Gerät einrichten' })).toBeTruthy();
    expect(screen.getByText(/^Das Konto ist gelöscht\. Die lokalen Daten/)).toBeTruthy();
  });

  it('shows nothing without account maintenance and loads with retry', async () => {
    const { user, backend } = await renderApp({}, (b) => {
      (b.account as NonNullable<typeof b.account>).fail = 'unavailable';
    });
    await user.click(screen.getByRole('button', { name: 'Einstellungen' }));
    const heading = await screen.findByRole('heading', { name: 'Konto löschen' });
    const card = within(heading.parentElement as HTMLElement);
    expect(await card.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    const account = backend.account as NonNullable<typeof backend.account>;
    vi.spyOn(account, 'getAccount').mockReturnValueOnce(pending());
    await user.click(card.getByRole('button', { name: 'Erneut versuchen' }));
    expect(await card.findByText('Wird geladen …')).toBeTruthy();
  });

  it('is absent without account maintenance', async () => {
    const { user } = await renderApp({ account: false });
    await user.click(screen.getByRole('button', { name: 'Einstellungen' }));
    await screen.findByRole('heading', { name: 'Einstellungen', level: 2 });
    expect(screen.queryByRole('heading', { name: 'Konto löschen' })).toBeNull();
  });
});
