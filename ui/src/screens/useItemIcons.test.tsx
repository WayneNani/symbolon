import { screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { FakeIcons } from '../backend/fake-icons';
import { expectAccessible, renderApp, stubBlobUrls } from '../test/helpers';

const ON = { enabled: true, service: 'https://icons.example.org' };
const row = (name: RegExp) => screen.getByRole('button', { name });
const icon = (name: RegExp) => row(name).querySelector('img');

let blobs: ReturnType<typeof stubBlobUrls>;

beforeEach(() => {
  blobs = stubBlobUrls();
});

afterEach(() => {
  blobs.restore();
});

describe('MainView with website icons', () => {
  it('refreshes after the unlock and shows the cached icons in the list', async () => {
    const { backend } = await renderApp({ icons: ON });
    const icons = backend.icons as FakeIcons;
    await waitFor(() => {
      expect(icon(/^Forgejo Favorit/)).not.toBeNull();
    });
    expect(icons.refreshes).toBe(1);
    expect(icon(/^WLAN Zuhause/)).toBeNull();
    await expectAccessible();
  });

  it('refreshes again after a sync and loads icons for a new list', async () => {
    const { backend, user } = await renderApp({ icons: ON });
    const icons = backend.icons as FakeIcons;
    await waitFor(() => {
      expect(icon(/^Forgejo Favorit/)).not.toBeNull();
    });
    const get = vi.spyOn(icons, 'getItemIcons');
    await user.click(screen.getByRole('button', { name: 'Jetzt synchronisieren' }));
    await waitFor(() => {
      expect(icons.refreshes).toBe(2);
    });
    await user.type(screen.getByRole('searchbox', { name: 'Einträge durchsuchen' }), 'bank');
    await waitFor(() => {
      expect(get).toHaveBeenLastCalledWith(['bank']);
    });
    expect(icon(/^Bank/)).not.toBeNull();
  });

  it('drops icons that arrive after the lock', async () => {
    const { backend, user } = await renderApp({ icons: ON });
    const icons = backend.icons as FakeIcons;
    await waitFor(() => {
      expect(icon(/^Forgejo Favorit/)).not.toBeNull();
    });
    let answer: (map: Record<string, string>) => void = () => undefined;
    const get = vi.spyOn(icons, 'getItemIcons').mockReturnValue(
      new Promise((resolve) => {
        answer = resolve;
      }),
    );
    await user.type(screen.getByRole('searchbox', { name: 'Einträge durchsuchen' }), 'bank');
    await waitFor(() => {
      expect(get).toHaveBeenCalled();
    });
    const before = blobs.created.length;
    await user.click(screen.getByRole('button', { name: /^Sperren/ }));
    expect(await screen.findByText(/Symbolon ist gesperrt/)).toBeTruthy();
    answer({ bank: 'AAAA' });
    await Promise.resolve();
    expect(blobs.created).toHaveLength(before);
    expect(document.querySelector('img')).toBeNull();
  });

  it('ignores failing refreshes and lookups (letter avatars, no message)', async () => {
    const { backend } = await renderApp({ icons: ON }, (b) => {
      const icons = b.icons as FakeIcons;
      icons.failNext('refresh', 'unavailable');
      icons.failNext('getItemIcons', 'unavailable');
    });
    const icons = backend.icons as FakeIcons;
    await waitFor(() => {
      expect(icons.refreshes).toBe(1);
    });
    expect(document.querySelector('img')).toBeNull();
    expect(document.body.textContent).not.toContain('Der Dienst ist gerade nicht erreichbar.');
  });

  it('shows no icons while they are off and asks nothing of a host without them', async () => {
    const { backend } = await renderApp();
    await waitFor(() => {
      expect((backend.icons as FakeIcons).refreshes).toBe(1);
    });
    expect(document.querySelector('img')).toBeNull();
    blobs.restore();
    await renderApp({ icons: false });
    expect(document.querySelector('img')).toBeNull();
  });
});
