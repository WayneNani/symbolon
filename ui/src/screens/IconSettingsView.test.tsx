import { screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { FakeBackend } from '../backend/fake';
import type { FakeIcons } from '../backend/fake-icons';
import type { IconSettings } from '../backend/icon-types';
import { expectAccessible, renderApp, renderWithBackend, stubBlobUrls } from '../test/helpers';
import { IconSettingsSection } from './IconSettingsView';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const view = () => within(screen.getByRole('region', { name: 'Website-Icons' }));
const toggle = () => view().getByRole<HTMLInputElement>('switch', { name: 'Website-Icons anzeigen' });
const address = () => view().getByRole<HTMLInputElement>('textbox', { name: 'Adresse des Icon-Dienstes' });
const save = () => view().getByRole<HTMLButtonElement>('button', { name: 'Speichern' });

let blobs: ReturnType<typeof stubBlobUrls>;

beforeEach(() => {
  blobs = stubBlobUrls();
});

afterEach(() => {
  blobs.restore();
});

async function openView(icons: IconSettings | true = true, prepare: (icons: FakeIcons) => void = () => undefined) {
  const app = await renderApp({ icons }, (backend) => {
    prepare(backend.icons as FakeIcons);
  });
  await app.user.click(nav().getByRole('button', { name: 'Website-Icons' }));
  await screen.findByRole('heading', { name: 'Website-Icons', level: 2 });
  return { ...app, icons: app.backend.icons as FakeIcons };
}

describe('IconSettingsView', () => {
  it('starts off and explains what the icon service learns', async () => {
    await openView();
    expect((await view().findByRole<HTMLInputElement>('switch')).checked).toBe(false);
    expect(address().disabled).toBe(true);
    expect(view().getByText(/Nur der Hostname aus der Adresse eines Eintrags/)).toBeTruthy();
    expect(view().getByText(/Team-Tresore verbieten/)).toBeTruthy();
    expect(view().getByText(/Ausschalten löscht alle gespeicherten Icons/)).toBeTruthy();
    await expectAccessible();
  });

  it('switches icons on with an address and shows them in the list', async () => {
    const { user, icons } = await openView();
    await user.click(await view().findByRole('switch'));
    await user.type(address(), '  https://icons.example.org ');
    await user.click(save());
    expect(await screen.findByText('Website-Icons eingeschaltet')).toBeTruthy();
    expect(await icons.getSettings()).toEqual({ enabled: true, service: 'https://icons.example.org' });
    await waitFor(() => {
      expect(icons.refreshes).toBe(2);
    });
    await user.click(nav().getByRole('button', { name: /^Alle Einträge/ }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^Forgejo Favorit/ }).querySelector('img')).not.toBeNull();
    });
  });

  it('shows the catalogue text for an invalid address', async () => {
    const { user, icons } = await openView();
    await user.click(await view().findByRole('switch'));
    await user.type(address(), 'http://icons.example.org/path');
    await user.click(save());
    const alert = await view().findByRole('alert');
    expect(alert.textContent).toBe(
      'Die Adresse muss mit https:// beginnen und darf nur einen Hostnamen und einen Port enthalten, keinen Pfad.',
    );
    expect(address().getAttribute('aria-invalid')).toBe('true');
    expect(address().getAttribute('aria-describedby')).toContain(alert.id);
    expect(save().disabled).toBe(false);
    expect(await icons.getSettings()).toEqual({ enabled: false, service: '' });
    await expectAccessible();
  });

  it('switches icons off and drops them from the list', async () => {
    const { user, icons } = await openView({ enabled: true, service: 'https://icons.example.org' });
    expect((await view().findByRole<HTMLInputElement>('switch')).checked).toBe(true);
    expect(address().value).toBe('https://icons.example.org');
    await user.click(toggle());
    expect(address().disabled).toBe(true);
    await user.click(save());
    expect(await screen.findByText('Website-Icons ausgeschaltet, gespeicherte Icons gelöscht')).toBeTruthy();
    await waitFor(() => {
      expect(address().value).toBe('');
    });
    expect(await icons.getSettings()).toEqual({ enabled: false, service: '' });
    await user.click(nav().getByRole('button', { name: /^Alle Einträge/ }));
    await screen.findByRole('button', { name: /^Forgejo Favorit/ });
    expect(document.querySelector('img')).toBeNull();
  });

  it('reports other failures as a toast and a settings load failure with retry', async () => {
    const { user, icons } = await openView(true, (i) => {
      i.failNext('getSettings', 'locked');
    });
    await user.click(await view().findByRole('button', { name: 'Erneut versuchen' }));
    icons.failNext('setSettings', 'unavailable');
    await user.click(await view().findByRole('switch'));
    await user.type(address(), 'https://icons.example.org');
    await user.click(save());
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    expect(view().queryByRole('alert')).toBeNull();
  });

  it('is absent without icons', async () => {
    await renderApp({ icons: false });
    expect(nav().queryByRole('button', { name: 'Website-Icons' })).toBeNull();
    const { container } = renderWithBackend(
      <IconSettingsSection onChanged={() => undefined} />,
      new FakeBackend({ locked: false, icons: false }),
    );
    expect(container.textContent).toBe('');
  });
});
