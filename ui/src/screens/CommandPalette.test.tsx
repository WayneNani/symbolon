import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { expectAccessible, renderApp } from '../test/helpers';

async function openPalette(options: Parameters<typeof renderApp>[0] = {}) {
  const app = await renderApp(options);
  await screen.findByRole('button', { name: 'Alle Einträge 14' });
  await app.user.keyboard('{Control>}k{/Control}');
  const dialog = await screen.findByRole('dialog', { name: 'Befehlspalette' });
  const input = within(dialog).getByRole('combobox', { name: 'Befehlspalette' });
  await waitFor(() => {
    expect(within(dialog).getAllByRole('option').length).toBeGreaterThan(4);
  });
  return { ...app, dialog, input };
}

const options = () => screen.getAllByRole('option');
const selected = () => screen.getAllByRole('option').find((option) => option.getAttribute('aria-selected') === 'true');
const toast = () => screen.getAllByRole('status').at(-1)?.textContent;

describe('CommandPalette', () => {
  it('lists actions, items and vaults and is accessible', async () => {
    const { input } = await openPalette();
    expect(document.activeElement).toBe(input);
    expect(screen.getByRole('group', { name: 'Aktionen' })).toBeTruthy();
    expect(within(screen.getByRole('group', { name: 'Einträge' })).getAllByRole('option')).toHaveLength(8);
    expect(within(screen.getByRole('group', { name: 'Tresore' })).getAllByRole('option')).toHaveLength(6);
    expect(input.getAttribute('aria-activedescendant')).toBe(options()[0]?.id);
    expect(selected()?.textContent).toContain('Neuer Eintrag');
    expect(screen.getByText(/Strg\+C Passwort kopieren/)).toBeTruthy();
    await expectAccessible();
  });

  it('moves the selection with the keyboard and wraps around', async () => {
    const { user, input } = await openPalette();
    const count = options().length;
    await user.keyboard('{ArrowDown}');
    expect(selected()).toBe(options()[1]);
    await user.keyboard('{ArrowUp}{ArrowUp}');
    expect(selected()).toBe(options()[count - 1]);
    await user.keyboard('{ArrowDown}');
    expect(selected()).toBe(options()[0]);
    await user.keyboard('{PageDown}');
    expect(selected()).toBe(options()[count - 1]);
    expect(input.getAttribute('aria-activedescendant')).toBe(options()[count - 1]?.id);
    await user.keyboard('{PageUp}');
    expect(selected()).toBe(options()[0]);
  });

  it('resets the selection when the query changes', async () => {
    const { user } = await openPalette();
    await user.keyboard('{ArrowDown}{ArrowDown}');
    await user.keyboard('n');
    expect(selected()).toBe(options()[0]);
  });

  it('runs an action with Enter', async () => {
    const { user } = await openPalette();
    await user.keyboard('sperr');
    await waitFor(() => {
      expect(selected()?.textContent).toContain('Jetzt sperren');
    });
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('heading', { name: 'Symbolon ist gesperrt' })).toBeTruthy();
  });

  it('opens an item with Enter', async () => {
    const { user } = await openPalette();
    await user.keyboard('netflix');
    await waitFor(() => {
      expect(selected()?.textContent).toContain('Netflix');
    });
    expect(selected()?.textContent).toContain('Streaming');
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('heading', { name: 'Netflix' })).toBeTruthy();
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('opens a vault', async () => {
    const { user } = await openPalette();
    await user.keyboard('homelab');
    await waitFor(() => {
      expect(options().at(-1)?.textContent).toBe('Tresor „homelab“ öffnen');
    });
    await user.keyboard('{PageDown}{Enter}');
    expect(await screen.findByRole('heading', { name: 'homelab' })).toBeTruthy();
  });

  it('opens the security center, the new item editor and all items', async () => {
    const { user } = await openPalette();
    await user.keyboard('sicherheit{Enter}');
    expect(await screen.findByRole('heading', { name: 'Sicherheitscenter' })).toBeTruthy();
    await user.keyboard('{Control>}k{/Control}');
    await screen.findByRole('dialog', { name: 'Befehlspalette' });
    await user.keyboard('alle einträge{Enter}');
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    await user.keyboard('{Control>}k{/Control}');
    await screen.findByRole('dialog', { name: 'Befehlspalette' });
    await user.keyboard('neuer{Enter}');
    expect(await screen.findByRole('dialog', { name: 'Neuer Eintrag' })).toBeTruthy();
  });

  it('copies the password of the selected item with Mod+C', async () => {
    const { user, backend } = await openPalette();
    await user.keyboard('forgejo');
    await waitFor(() => {
      expect(selected()?.textContent).toContain('Forgejo');
    });
    expect(within(selected() as HTMLElement).getByText('Strg+C')).toBeTruthy();
    await user.keyboard('{Control>}c{/Control}');
    await waitFor(() => {
      expect(toast()).toBe('Passwort kopiert · wird in 30 s aus der Zwischenablage gelöscht');
    });
    expect(backend.copied).toEqual([{ itemId: 'forgejo', fieldId: 'forgejo-f1' }]);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('does not copy from items without a secret, from actions or without the modifier', async () => {
    const { user, backend } = await openPalette();
    await user.keyboard('{Control>}c{/Control}');
    await user.keyboard('versicherung');
    await waitFor(() => {
      expect(selected()?.textContent).toContain('Versicherung');
    });
    await user.keyboard('{Control>}c{/Control}');
    await user.keyboard('{Alt>}c{/Alt}');
    expect(backend.copied).toEqual([]);
    expect(screen.getByRole('dialog', { name: 'Befehlspalette' })).toBeTruthy();
  });

  it('reports copy failures', async () => {
    const { user, backend } = await openPalette();
    backend.setFailure('copyField', 'locked');
    await user.keyboard('bank');
    await waitFor(() => {
      expect(selected()?.textContent).toContain('Bank');
    });
    await user.keyboard('{Control>}c{/Control}');
    await waitFor(() => {
      expect(toast()).toBe('Symbolon ist gesperrt.');
    });
  });

  it('shows an empty state and ignores navigation without results', async () => {
    const { user, input } = await openPalette();
    await user.keyboard('zzzz');
    expect(await screen.findByText('Keine Treffer')).toBeTruthy();
    await waitFor(() => {
      expect(screen.queryAllByRole('option')).toHaveLength(0);
    });
    expect(input.getAttribute('aria-activedescendant')).toBeNull();
    await user.keyboard('{ArrowDown}{Enter}');
    expect(screen.getByRole('dialog', { name: 'Befehlspalette' })).toBeTruthy();
    await expectAccessible();
  });

  it('follows the pointer', async () => {
    const { user } = await openPalette();
    const target = screen.getByRole('option', { name: 'Tresor „Privat“ öffnen' });
    await user.hover(target);
    expect(selected()).toBe(target);
    await user.click(target);
    expect(await screen.findByRole('heading', { name: 'Privat' })).toBeTruthy();
  });

  it('lists items even when the vault names are unknown', async () => {
    const app = await renderApp({}, (backend) => {
      backend.setFailure('getOverview', 'unavailable');
    });
    await app.user.keyboard('{Control>}k{/Control}');
    await screen.findByRole('dialog', { name: 'Befehlspalette' });
    await app.user.keyboard('netflix');
    await waitFor(() => {
      expect(selected()?.textContent).toBe('NNetflix Strg+C');
    });
    expect(screen.queryByRole('group', { name: 'Tresore' })).toBeNull();
  });

  it('shows macOS shortcuts', async () => {
    await openPaletteMac();
    expect(screen.getByText(/⌘C Passwort kopieren/)).toBeTruthy();
    expect(within(selected() as HTMLElement).getByText('⌘N')).toBeTruthy();
  });
});

async function openPaletteMac() {
  const app = await renderApp({ info: { platform: 'mac', preview: false } });
  await app.user.keyboard('{Meta>}k{/Meta}');
  await screen.findByRole('dialog', { name: 'Befehlspalette' });
  return app;
}
