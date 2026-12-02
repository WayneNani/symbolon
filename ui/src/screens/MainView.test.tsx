import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { sampleData } from '../backend/sample';
import { expectAccessible, renderApp } from '../test/helpers';

const listRegion = () => screen.getAllByRole('region')[0] as HTMLElement;
const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
/** Titles of the item list, in order. */
const titles = () =>
  within(listRegion())
    .queryAllByRole('listitem')
    .map((li) => li.querySelector('.font-semibold')?.firstChild?.textContent);

describe('MainView', () => {
  it('shows sections, counts and items like the mockup and is accessible', async () => {
    await renderApp();
    expect((await nav().findByRole('button', { name: 'Alle Einträge 14' })).getAttribute('aria-current')).toBe('page');
    expect(nav().getByRole('heading', { name: 'Persönlich' })).toBeTruthy();
    expect(nav().getByRole('heading', { name: 'Team · Gruppen' })).toBeTruthy();
    expect(nav().getByRole('button', { name: 'homelab 2' })).toBeTruthy();
    expect(nav().getByRole('button', { name: 'Sicherheit 2 offene Warnungen' })).toBeTruthy();
    expect(await screen.findByRole('button', { name: 'Forgejo Favorit git.example.org · alex Passkey 2FA' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Kein Eintrag ausgewählt' })).toBeTruthy();
    expect(screen.getByText(/Strg\+K die Befehlspalette/)).toBeTruthy();
    await expectAccessible();
  });

  it('opens an item and is accessible with the detail', async () => {
    const { user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: /^Forgejo Favorit/ }));
    expect(await screen.findByRole('heading', { name: 'Forgejo' })).toBeTruthy();
    expect(screen.getByRole('button', { name: /^Forgejo Favorit/ }).getAttribute('aria-current')).toBe('true');
    await expectAccessible();
  });

  it('searches and shows an empty state without matches', async () => {
    const { user } = await renderApp();
    const search = screen.getByRole('searchbox', { name: 'Einträge durchsuchen' });
    await user.type(search, 'bank');
    await waitFor(() => {
      expect(titles()).toEqual(['Bank']);
    });
    await user.clear(search);
    await user.type(search, 'zzz');
    expect(await screen.findByRole('heading', { name: 'Keine Treffer' })).toBeTruthy();
    expect(screen.getByText('Nichts passt zu „zzz“.')).toBeTruthy();
    await expectAccessible();
  });

  it('filters by type', async () => {
    const { user } = await renderApp();
    const chip = screen.getByRole('button', { name: 'Karten' });
    await user.click(chip);
    expect(chip.getAttribute('aria-pressed')).toBe('true');
    await waitFor(() => {
      expect(titles()).toEqual(['Kreditkarte']);
    });
  });

  it('switches scopes and vaults', async () => {
    const { user } = await renderApp();
    await user.click(nav().getByRole('button', { name: /Favoriten/ }));
    expect(await screen.findByRole('heading', { name: 'Favoriten' })).toBeTruthy();
    await waitFor(() => {
      expect(titles()).toEqual(['Bank', 'Forgejo']);
    });
    await user.click(nav().getByRole('button', { name: /Zuletzt benutzt/ }));
    await waitFor(() => {
      expect(titles()).toEqual(['Forgejo', 'Hypervisor', 'Bank']);
    });
    await user.click(await nav().findByRole('button', { name: /homelab/ }));
    expect(await screen.findByRole('heading', { name: 'homelab' })).toBeTruthy();
    expect(within(listRegion()).getByText('2')).toBeTruthy();
  });

  it('offers to create the first item in an empty vault', async () => {
    const data = sampleData(Date.now());
    data.vaults.push({ id: 'empty', name: 'Leer', section: 'personal', color: 'gray', itemCount: 0, writable: true });
    const { user } = await renderApp({ data });
    await user.click(await nav().findByRole('button', { name: /Leer/ }));
    expect(await screen.findByRole('heading', { name: 'Noch keine Einträge' })).toBeTruthy();
    await user.click(screen.getAllByRole('button', { name: 'Neuer Eintrag' })[1] as HTMLElement);
    const dialog = await screen.findByRole('dialog', { name: 'Neuer Eintrag' });
    expect(within(dialog).getByRole<HTMLSelectElement>('combobox', { name: 'Tresor' }).value).toBe('empty');
  });

  it('cannot create without a writable vault', async () => {
    const data = sampleData(Date.now());
    data.vaults = data.vaults.map((vault) => ({ ...vault, writable: false }));
    data.items = [];
    const { user } = await renderApp({ data });
    expect(await screen.findByRole('heading', { name: 'Noch keine Einträge' })).toBeTruthy();
    const buttons = screen.getAllByRole('button', { name: 'Neuer Eintrag' });
    expect(buttons).toHaveLength(1);
    expect((buttons[0] as HTMLButtonElement).disabled).toBe(true);
    await user.keyboard('{Control>}n{/Control}');
    expect(await screen.findByText('Es gibt keinen Tresor, in den du schreiben darfst.')).toBeTruthy();
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Speichern' }).disabled).toBe(true);
  });

  it('shows list errors with retry', async () => {
    const { backend, user } = await renderApp();
    backend.setFailure('listItems', 'integrity');
    await user.click(screen.getByRole('button', { name: 'Notizen' }));
    expect((await screen.findByRole('alert')).textContent).toContain('Die Prüfung ist fehlgeschlagen.');
    backend.setFailure('listItems', null);
    await user.click(screen.getByRole('button', { name: 'Erneut versuchen' }));
    await waitFor(() => {
      expect(titles()).toEqual(['Versicherung', 'WLAN Zuhause']);
    });
  });

  it('works without an overview', async () => {
    await renderApp({}, (backend) => {
      backend.setFailure('getOverview', 'unavailable');
    });
    expect(nav().queryByRole('heading', { name: 'Persönlich' })).toBeNull();
    expect(nav().getByRole('button', { name: 'Alle Einträge' })).toBeTruthy();
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Neuer Eintrag' }).disabled).toBe(true);
  });

  it('moves through the list with the arrow keys', async () => {
    const { user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: /^Alex Beispiel/ }));
    await user.keyboard('{ArrowUp}');
    expect(screen.getByRole('button', { name: /^Alex Beispiel/ }).getAttribute('aria-current')).toBe('true');
    await user.keyboard('{ArrowDown}');
    expect(await screen.findByRole('heading', { name: 'Backup-Schlüssel' })).toBeTruthy();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: /^Backup-Schlüssel/ }));
    await user.keyboard('x');
    expect(screen.getByRole('button', { name: /^Backup-Schlüssel/ }).getAttribute('aria-current')).toBe('true');
  });

  it('handles the global shortcuts', async () => {
    const { user } = await renderApp();
    await user.keyboard('{Control>}k{/Control}');
    expect(await screen.findByRole('dialog', { name: 'Befehlspalette' })).toBeTruthy();
    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    await user.keyboard('{Control>}f{/Control}');
    expect(document.activeElement).toBe(screen.getByRole('searchbox'));
    await user.keyboard('{Control>}x{/Control}k');
    expect(screen.queryByRole('dialog')).toBeNull();
    await user.keyboard('{Control>}n{/Control}');
    expect(await screen.findByRole('dialog', { name: 'Neuer Eintrag' })).toBeTruthy();
    await user.keyboard('{Escape}');
    await user.keyboard('{Control>}l{/Control}');
    expect(await screen.findByRole('heading', { name: 'Symbolon ist gesperrt' })).toBeTruthy();
  });

  it('uses ⌘ on macOS', async () => {
    const { user } = await renderApp({ info: { platform: 'mac', preview: false } });
    expect(screen.getByRole('button', { name: 'Befehlspalette öffnen' }).textContent).toBe('⌘K');
    await user.keyboard('{Control>}k{/Control}');
    expect(screen.queryByRole('dialog')).toBeNull();
    await user.keyboard('{Meta>}k{/Meta}');
    expect(await screen.findByRole('dialog', { name: 'Befehlspalette' })).toBeTruthy();
  });

  it('opens the security center and returns to the items when searching', async () => {
    const { user } = await renderApp();
    await user.click(nav().getByRole('button', { name: /Sicherheit/ }));
    expect(await screen.findByRole('heading', { name: 'Sicherheitscenter' })).toBeTruthy();
    await user.type(screen.getByRole('searchbox'), 'mail');
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
  });

  it('opens the palette from the sidebar and locks from the sidebar', async () => {
    const { user } = await renderApp();
    await user.click(screen.getByRole('button', { name: 'Befehlspalette öffnen' }));
    expect(await screen.findByRole('dialog', { name: 'Befehlspalette' })).toBeTruthy();
    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('button', { name: /Sperren/ }));
    expect(await screen.findByRole('heading', { name: 'Symbolon ist gesperrt' })).toBeTruthy();
  });
});
