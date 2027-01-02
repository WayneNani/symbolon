import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { sampleData } from '../backend/sample';
import { expectAccessible, pending, renderApp } from '../test/helpers';

const NOW = Date.parse('2026-11-20T12:00:00Z');
const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const toast = () => screen.getAllByRole('status').at(-1)?.textContent;

async function openTrash(...args: Parameters<typeof renderApp>) {
  const app = await renderApp({ now: () => NOW, ...args[0] }, args[1]);
  await app.user.click(await nav().findByRole('button', { name: /^Papierkorb/ }));
  await screen.findByRole('heading', { name: 'Papierkorb' });
  return app;
}

const trashList = () => within(screen.getByRole('region', { name: 'Papierkorb' })).getByRole('list');

describe('TrashView', () => {
  it('lists trashed items with vault and dates and is accessible', async () => {
    await openTrash();
    expect(nav().getByRole('button', { name: 'Papierkorb 2' }).getAttribute('aria-current')).toBe('page');
    expect(screen.getByText('Einträge im Papierkorb werden 30 Tage nach dem Löschen endgültig gelöscht.')).toBeTruthy();
    const items = within(await waitFor(trashList)).getAllByRole('listitem');
    expect(items.map((li) => li.textContent)).toEqual([
      'AAlter Router Privat · gelöscht am 17.11.2026 · endgültig gelöscht am 17.12.2026WiederherstellenEndgültig löschen',
      'AAlter Streamingdienst Streaming · gelöscht am 08.11.2026 · endgültig gelöscht am 08.12.2026nur lesenWiederherstellenEndgültig löschen',
    ]);
    expect(screen.getByRole<HTMLButtonElement>('button', { name: '„Alter Streamingdienst“ wiederherstellen' }).disabled).toBe(true);
    expect(screen.getByRole<HTMLButtonElement>('button', { name: '„Alter Streamingdienst“ endgültig löschen' }).disabled).toBe(true);
    expect(screen.getByRole<HTMLButtonElement>('button', { name: '„Alter Router“ endgültig löschen' }).disabled).toBe(false);
    expect(document.body.textContent).not.toContain('Regal-Kiefer-Wolke-09');
    await expectAccessible();
  });

  it('restores an item into the lists', async () => {
    const { user } = await openTrash();
    await user.click(await screen.findByRole('button', { name: '„Alter Router“ wiederherstellen' }));
    await waitFor(() => {
      expect(within(trashList()).getAllByRole('listitem')).toHaveLength(1);
    });
    expect(toast()).toBe('„Alter Router“ wiederhergestellt');
    expect(await nav().findByRole('button', { name: 'Papierkorb 1' })).toBeTruthy();
    expect(nav().getByRole('button', { name: 'Alle Einträge 15' })).toBeTruthy();
    await user.click(nav().getByRole('button', { name: /^Alle Einträge/ }));
    expect(await screen.findByRole('button', { name: /^Alter Router/ })).toBeTruthy();
  });

  it('purges an item only after confirmation', async () => {
    const { user, backend } = await openTrash();
    await user.click(await screen.findByRole('button', { name: '„Alter Router“ endgültig löschen' }));
    const dialog = await screen.findByRole('dialog', { name: '„Alter Router“ endgültig löschen?' });
    expect(within(dialog).getByText(/Das kann nicht rückgängig gemacht werden\./)).toBeTruthy();
    await expectAccessible();
    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect((await backend.listTrash()).map((item) => item.id)).toEqual(['old-router', 'old-streaming']);

    await user.click(screen.getByRole('button', { name: '„Alter Router“ endgültig löschen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Endgültig löschen' }));
    await waitFor(() => {
      expect(screen.queryByText('Alter Router')).toBeNull();
    });
    expect(toast()).toBe('„Alter Router“ endgültig gelöscht');
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(await nav().findByRole('button', { name: 'Papierkorb 1' })).toBeTruthy();
  });

  it('reports failed restores and purges', async () => {
    const { user, backend } = await openTrash();
    backend.setFailure('restoreItem', 'unavailable');
    await user.click(await screen.findByRole('button', { name: '„Alter Router“ wiederherstellen' }));
    await waitFor(() => {
      expect(toast()).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
    backend.setFailure('purgeItem', 'locked');
    await user.click(screen.getByRole('button', { name: '„Alter Router“ endgültig löschen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Endgültig löschen' }));
    await waitFor(() => {
      expect(toast()).toBe('Symbolon ist gesperrt.');
    });
    expect(within(trashList()).getAllByRole('listitem')).toHaveLength(2);
  });

  it('shows an empty trash', async () => {
    const data = sampleData(NOW);
    data.items = data.items.filter((item) => item.trashedAt === null);
    await openTrash({ data });
    expect(await screen.findByRole('heading', { name: 'Der Papierkorb ist leer' })).toBeTruthy();
    expect(nav().getByRole('button', { name: 'Papierkorb 0' })).toBeTruthy();
    await expectAccessible();
  });

  it('names no purge date for an item without one', async () => {
    await openTrash({}, (backend) => {
      const list = backend.listTrash.bind(backend);
      vi.spyOn(backend, 'listTrash').mockImplementation(async () => (await list()).map((item) => ({ ...item, purgeAt: '' })));
    });
    expect(await screen.findByText('Privat · gelöscht am 17.11.2026')).toBeTruthy();
  });

  it('offers no restore for an AI agent', async () => {
    await openTrash({}, (backend) => {
      const list = backend.listTrash.bind(backend);
      vi.spyOn(backend, 'listTrash').mockImplementation(async () => (await list()).map((item) => ({ ...item, type: 'agent' })));
    });
    expect(await screen.findByRole('button', { name: '„Alter Router“ endgültig löschen' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /wiederherstellen$/ })).toBeNull();
  });

  it('works without vault names', async () => {
    await openTrash({}, (backend) => {
      backend.setFailure('getOverview', 'unavailable');
    });
    expect(await screen.findByText('gelöscht am 17.11.2026 · endgültig gelöscht am 17.12.2026')).toBeTruthy();
  });

  it('shows loading and error states with retry', async () => {
    const { user, backend } = await openTrash({}, (b) => {
      b.setFailure('listTrash', 'integrity');
    });
    expect((await screen.findByRole('alert')).textContent).toContain('Die Prüfung ist fehlgeschlagen.');
    backend.setFailure('listTrash', null);
    vi.spyOn(backend, 'listTrash').mockReturnValueOnce(pending());
    await user.click(screen.getByRole('button', { name: 'Erneut versuchen' }));
    expect(await screen.findByText('Wird geladen …')).toBeTruthy();
  });

  it('receives items moved to the trash from the item view', async () => {
    const { user } = await renderApp({ now: () => NOW });
    await user.click(await screen.findByRole('button', { name: /^Bank/ }));
    await user.click(await screen.findByRole('button', { name: 'In den Papierkorb' }));
    expect(await screen.findByRole('heading', { name: 'Kein Eintrag ausgewählt' })).toBeTruthy();
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: /^Bank/ })).toBeNull();
    });
    await user.click(await nav().findByRole('button', { name: 'Papierkorb 3' }));
    expect(await screen.findByText('Bank')).toBeTruthy();
    await user.type(screen.getByRole('searchbox'), 'mail');
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
  });
});
