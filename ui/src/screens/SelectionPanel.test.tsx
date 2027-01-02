import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { FakeOptions } from '../backend/fake';
import { expectAccessible, renderApp } from '../test/helpers';

type User = ReturnType<typeof userEvent.setup>;

const button = (name: string | RegExp) => screen.getByRole('button', { name });
const row = (name: RegExp) => screen.findByRole('checkbox', { name });
const toast = () => screen.getAllByRole('status').map((e) => e.textContent);

async function pick(user: User, ...names: RegExp[]) {
  await user.click(await screen.findByRole('button', { name: 'Auswählen' }));
  for (const name of names) {
    await user.click(await row(name));
  }
}

const start = async (names: RegExp[], options: FakeOptions = {}) => {
  const app = await renderApp(options);
  await pick(app.user, ...names);
  return app;
};

describe('Selecting items', () => {
  it('picks with clicks and the box for all, and ends with the button', async () => {
    const { user } = await start([/^Bank/, /^WLAN/, /^Mail/]);
    await user.click(await row(/^Mail/));
    expect(screen.getByRole('heading', { name: '2 ausgewählt' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: '2 Einträge ausgewählt' })).toBeTruthy();
    expect(screen.getByText('Bank, WLAN Zuhause · aus „Privat“ und „Haushalt“')).toBeTruthy();
    await expectAccessible();
    const all = screen.getByRole('checkbox', { name: 'Alle auswählen' });
    expect(all.getAttribute('aria-checked')).toBe('mixed');
    await user.click(all);
    expect(all.getAttribute('aria-checked')).toBe('true');
    expect(screen.getByRole('heading', { name: '14 ausgewählt' })).toBeTruthy();
    await user.click(all);
    expect(screen.getByText(/^Wähle links aus/)).toBeTruthy();
    expect(button('In den Papierkorb').hasAttribute('disabled')).toBe(true);
    await user.click(button('Fertig'));
    expect(screen.queryByRole('checkbox')).toBeNull();
    expect(screen.getByRole('heading', { name: 'Kein Eintrag ausgewählt' })).toBeTruthy();
  });

  it('picks all with Ctrl+A and ends with Escape, but not from a text field', async () => {
    const { user } = await renderApp();
    await screen.findByRole('button', { name: /^Bank/ });
    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('searchbox'));
    await user.keyboard('{Control>}a{/Control}');
    expect(screen.queryByRole('checkbox')).toBeNull();
    await user.click(button('Karten'));
    await user.click(button('Alle'));
    await screen.findByRole('button', { name: /^Bank/ });
    await user.keyboard('{Control>}a{/Control}');
    expect(screen.getByRole('heading', { name: '14 ausgewählt' })).toBeTruthy();
    // The arrow keys only move while selecting.
    (await row(/^Bank/)).focus();
    await user.keyboard('{ArrowDown}');
    expect(screen.getByRole('heading', { name: '14 ausgewählt' })).toBeTruthy();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('checkbox')).toBeNull();
  });

  it('drops what the list does not show any more, and says so', async () => {
    const { user } = await start([/^Bank/, /^WLAN/]);
    await user.type(screen.getByRole('searchbox'), 'bank');
    expect(await screen.findByText('1 Eintrag abgewählt, weil die Liste ihn nicht mehr zeigt')).toBeTruthy();
    expect(screen.getByRole('heading', { name: '1 Eintrag ausgewählt' })).toBeTruthy();
    await user.click(await row(/^Bank/));
    expect(screen.queryByText(/abgewählt/)).toBeNull();
  });

  it('ends when an item is opened from the palette', async () => {
    const { user } = await start([/^Bank/]);
    await user.keyboard('{Control>}k{/Control}');
    await user.type(await screen.findByRole('combobox'), 'mail');
    await user.click(await screen.findByRole('option', { name: /Mail/ }));
    expect(await screen.findByRole('heading', { name: 'Mail' })).toBeTruthy();
    expect(screen.queryByRole('checkbox')).toBeNull();
  });
});

describe('Actions on several items', () => {
  it('adds favourites', async () => {
    const { user, backend } = await start([/^Mail/, /^WLAN/]);
    backend.setFailure('setFavorites', 'invalid');
    await user.click(button('Zu Favoriten hinzufügen'));
    await waitFor(() => {
      expect(toast()).toContain('Mehr als 1000 Favoriten gehen nicht.');
    });
    backend.setFailure('setFavorites', 'unavailable');
    await user.click(button('Zu Favoriten hinzufügen'));
    await waitFor(() => {
      expect(toast()).toContain('Der Dienst ist gerade nicht erreichbar.');
    });
    backend.setFailure('setFavorites', null);
    await user.click(button('Zu Favoriten hinzufügen'));
    expect(await screen.findByRole('button', { name: /^WLAN Zuhause Favorit/ })).toBeTruthy();
  });

  it('asks before two items go to the trash, with the vaults and who loses them', async () => {
    const { user, backend } = await start([/^Mail/, /^WLAN/, /^Versicherung/, /^Netflix/]);
    await user.click(button('In den Papierkorb'));
    const dialog = within(await screen.findByRole('dialog', { name: '3 Einträge in den Papierkorb?' }));
    expect(dialog.getByText(/^Gelöscht werden 1 aus „Privat“ und 2 aus „Haushalt“\./)).toBeTruthy();
    expect(dialog.getByText(/^Mara und Jonas haben die geteilten Einträge danach auch nicht mehr\.$/)).toBeTruthy();
    expect(dialog.getByText('Bleibt, wo es ist: „Netflix“: nur lesen')).toBeTruthy();
    await expectAccessible();
    await user.click(dialog.getByRole('button', { name: '3 in den Papierkorb' }));
    await waitFor(() => {
      expect(toast()).toContain('3 Einträge in den Papierkorb verschoben');
    });
    expect((await backend.listTrash()).slice(0, 3).map((i) => i.id).sort()).toEqual(['insurance', 'mail', 'wifi']);
    expect(screen.queryByRole('checkbox')).toBeNull();
  });

  it('moves a single item to the trash without a question, once', async () => {
    const { user, backend } = await start([/^Mail/]);
    const trash = backend.trashItems.bind(backend);
    let go: () => void = () => undefined;
    const spy = vi.spyOn(backend, 'trashItems').mockImplementation((ids) => new Promise<void>((resolve) => (go = resolve)).then(() => trash(ids)));
    await user.click(button('In den Papierkorb'));
    for (const name of ['In den Papierkorb', 'Verschieben oder kopieren', 'Zu Favoriten hinzufügen']) {
      expect(button(name).hasAttribute('disabled')).toBe(true);
    }
    act(() => {
      go();
    });
    await waitFor(() => {
      expect(toast()).toContain('1 Eintrag in den Papierkorb verschoben');
    });
    expect(spy).toHaveBeenCalledTimes(1);
    expect((await backend.listTrash())[0]?.id).toBe('mail');
  });

  it('names what stayed and keeps it selected', async () => {
    const { user, backend } = await start([/^Mail/, /^WLAN/]);
    const trash = backend.trashItems.bind(backend);
    vi.spyOn(backend, 'trashItems').mockImplementationOnce(async () => {
      await trash(['mail']);
      return { kept: [{ id: 'wifi', title: 'WLAN Zuhause', code: 'write-lost' }] };
    });
    await user.click(button('In den Papierkorb'));
    await user.click(await screen.findByRole('button', { name: '2 in den Papierkorb' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/^Nicht alles kam in den Papierkorb„WLAN Zuhause“: Dieser Tresor nimmt/);
    expect(await screen.findByRole('heading', { name: '1 Eintrag ausgewählt' })).toBeTruthy();
    await expectAccessible();
    await user.click(button('In den Papierkorb'));
    await waitFor(() => {
      expect(toast()).toContain('1 Eintrag in den Papierkorb verschoben');
    });
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('says why nothing can go to the trash', async () => {
    const { user, backend } = await start([/^Mail/, /^WLAN/]);
    vi.spyOn(backend, 'planTrash').mockResolvedValue({
      items: [], losers: [], sources: [], stays: [{ id: 'wifi', title: 'WLAN Zuhause', reason: 'stopped' }],
    });
    await user.click(button('In den Papierkorb'));
    expect(await screen.findByText('Nichts davon kann in den Papierkorb')).toBeTruthy();
    expect(screen.getByText('„WLAN Zuhause“: der Tresor ist angehalten')).toBeTruthy();
    expect(screen.getByRole('heading', { name: '2 ausgewählt' })).toBeTruthy();
  });
});
