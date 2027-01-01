import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { FAKE_PAIRING_CODE, FakeBackend } from '../backend/fake';
import { BackendError } from '../backend/types';
import { de } from '../i18n';
import { expectAccessible, renderApp } from '../test/helpers';

async function fillAndStart(user: ReturnType<typeof userEvent.setup>, server = 'https://vault.example.org') {
  await user.type(await screen.findByLabelText('Server'), server);
  await user.type(screen.getByLabelText('Konto'), 'alice');
  await user.clear(screen.getByLabelText('Name dieses Geräts'));
  await user.type(screen.getByLabelText('Name dieses Geräts'), 'Laptop');
  await user.click(screen.getByRole('button', { name: 'Kopplung starten' }));
}

describe('SetupScreen', () => {
  it('pairs a new installation and opens the vault', async () => {
    const backend = new FakeBackend({ setup: 'new', info: { preview: false } });
    const start = vi.spyOn(backend, 'startPairing');
    const user = userEvent.setup();
    render(<App backend={backend} />);
    expect(await screen.findByRole('heading', { name: 'Dieses Gerät einrichten' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Koppeln', pressed: true })).toBeTruthy();
    // The key store's pairing takes the RP ID from the other device.
    expect(screen.queryByLabelText('Passkey-RP-ID (optional)')).toBeNull();
    await expectAccessible();
    await fillAndStart(user);
    expect(start).toHaveBeenCalledWith({ server: 'https://vault.example.org', handle: 'alice', deviceName: 'Laptop', rpId: '' });
    expect(await screen.findByRole('heading', { name: 'Kopplungscode' })).toBeTruthy();
    expect(screen.getByText(FAKE_PAIRING_CODE)).toBeTruthy();
    expect(await screen.findByRole('img', { name: 'QR-Code mit dem Kopplungscode' })).toBeTruthy();
    expect(screen.getAllByRole('status')[0]?.textContent).toBe('Warte auf das andere Gerät …');
    await expectAccessible();
    await waitFor(() => {
      expect(() => {
        backend.approvePairing();
      }).not.toThrow();
    });
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
  });

  it('shows refusals and lets the user cancel a pairing', async () => {
    const backend = new FakeBackend({ setup: 'new', info: { preview: false } });
    const user = userEvent.setup();
    render(<App backend={backend} />);
    await fillAndStart(user, 'http://insecure.example.org');
    expect((await screen.findByRole('alert')).textContent).toBe('Die Eingaben sind unvollständig oder ungültig.');
    await user.clear(screen.getByLabelText('Server'));
    await fillAndStart(user);
    await user.click(await screen.findByRole('button', { name: 'Abbrechen' }));
    expect(await screen.findByRole('button', { name: 'Kopplung starten' })).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('shows a failed wait', async () => {
    const backend = new FakeBackend({ setup: 'new', info: { preview: false } });
    vi.spyOn(backend, 'awaitPairing').mockRejectedValue(new BackendError('unavailable'));
    const user = userEvent.setup();
    render(<App backend={backend} />);
    await fillAndStart(user);
    expect((await screen.findByRole('alert')).textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
  });

  it('continues a pairing that was started before (the code comes from the backend)', async () => {
    const backend = new FakeBackend({ setup: 'pairing', info: { preview: false } });
    render(<App backend={backend} />);
    expect(await screen.findByText(FAKE_PAIRING_CODE)).toBeTruthy();
    await waitFor(() => {
      expect(() => {
        backend.approvePairing();
      }).not.toThrow();
    });
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
  });

  it('ignores the outcome of a wait after the screen is gone', async () => {
    const backend = new FakeBackend({ setup: 'pairing', info: { preview: false } });
    let reject: (error: unknown) => void = () => undefined;
    vi.spyOn(backend, 'awaitPairing').mockReturnValue(
      new Promise((_, r) => {
        reject = r;
      }),
    );
    const { unmount } = render(<App backend={backend} />);
    await screen.findByText(FAKE_PAIRING_CODE);
    unmount();
    await act(async () => {
      reject(new BackendError('cancelled'));
      await Promise.resolve();
    });
    expect(document.body.textContent).toBe('');
  });

  it('refuses setup without a key store and warns about a file key', async () => {
    render(<App backend={new FakeBackend({ setup: 'new', keyStore: null })} />);
    expect((await screen.findByRole('alert')).textContent).toContain('Kein Schlüsselspeicher gefunden');
    expect(screen.queryByRole('button', { name: 'Kopplung starten' })).toBeNull();
    await expectAccessible();
  });

  it('offers the ways with security keys only without a key store (07 KS-14g)', async () => {
    const backend = new FakeBackend({ setup: 'new', keyStore: null, securityKey: 'available', info: { preview: false } });
    const user = userEvent.setup();
    render(<App backend={backend} />);
    // The loading frame has the same title: wait for the form.
    expect(await screen.findByText(/Kein Schlüsselspeicher des Systems gefunden\..*nur mit einem Sicherheitsschlüssel schützen\./)).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Dieses Gerät einrichten' })).toBeTruthy();
    expect(screen.queryByText(/Kein Schlüsselspeicher gefunden/)).toBeNull();
    expect(screen.getByRole('button', { name: 'Koppeln', pressed: true })).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Neues Konto' }));
    expect(screen.getByRole('heading', { name: 'Neues Konto anlegen' })).toBeTruthy();
    const keyChoice = await screen.findByRole<HTMLInputElement>('radio', { name: 'Mit Sicherheitsschlüssel' });
    await waitFor(() => {
      expect(keyChoice.checked).toBe(true);
    });
    expect(screen.getByRole('radio', { name: 'Nur dieses Gerät schützen' })).toBeTruthy();
    expect(screen.queryByRole('radio', { name: 'Mit dem Schlüsselspeicher des Systems' })).toBeNull();
    await expectAccessible();
    const account = backend.account;
    if (account === undefined) {
      throw new Error('no account backend');
    }
    const begin = vi.spyOn(account, 'beginKeySetup');
    const start = vi.spyOn(account, 'startAccount');
    await user.type(screen.getByLabelText('Server'), 'https://vault.example.org');
    await user.type(screen.getByLabelText('Konto'), 'carol');
    await user.type(screen.getByLabelText('Einladungstoken (vom Betreiber)'), 'invite-1');
    await user.click(screen.getByRole('button', { name: 'Weiter zum Schlüssel' }));
    expect(await screen.findByText('Gewählter Weg: Mit Sicherheitsschlüssel')).toBeTruthy();
    expect(begin).toHaveBeenCalledWith(expect.objectContaining({ handle: 'carol' }), false);
    expect(start).not.toHaveBeenCalled();
  });

  it('stops without a key store when the app reaches no security keys', async () => {
    const backend = new FakeBackend({ setup: 'new', keyStore: null, securityKey: 'available' });
    const key = backend.securityKey;
    if (key === undefined) {
      throw new Error('no security key backend');
    }
    const original = key.getSecurityKey.bind(key);
    key.getSecurityKey = () => original().then((status) => ({ ...status, available: false }));
    render(<App backend={backend} />);
    expect((await screen.findByRole('alert')).textContent).toContain('Kein Schlüsselspeicher gefunden');
    expect(screen.queryByRole('radio')).toBeNull();
    const failing = new FakeBackend({ setup: 'new', keyStore: null, securityKey: 'available' });
    const failingKey = failing.securityKey;
    if (failingKey === undefined) {
      throw new Error('no security key backend');
    }
    failingKey.getSecurityKey = () => Promise.reject(new BackendError('unavailable'));
    render(<App backend={failing} />);
    await waitFor(() => {
      expect(screen.getAllByRole('alert')).toHaveLength(2);
    });
  });

  it('warns when the device key is kept in a file', async () => {
    render(<App backend={new FakeBackend({ setup: 'new', keyStore: 'file' })} />);
    expect(await screen.findByText(/SYMBOLON_KEY_STORE=file/)).toBeTruthy();
  });
});

describe('SyncStatusLine', () => {
  const sidebar = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));

  it('shows the last sync and syncs on request', async () => {
    const { backend, user } = await renderApp({ now: () => Date.parse('2026-11-23T12:00:00Z') });
    const sync = vi.spyOn(backend, 'syncNow');
    expect((await sidebar().findByRole('status')).textContent).toContain('Synchronisiert');
    await user.click(sidebar().getByRole('button', { name: 'Jetzt synchronisieren' }));
    expect(sync).toHaveBeenCalled();
    await expectAccessible();
  });

  it('shows offline, the local copy, unconfirmed, failed vaults and pending maintenance', async () => {
    await renderApp({
      sync: {
        state: 'offline',
        lastSync: null,
        device: 'unconfirmed',
        failedVaults: ['a', 'b'],
        maintenancePending: true,
        localCopy: true,
      },
    });
    const status = await sidebar().findByRole('status');
    expect(status.textContent).toContain('Offline: Server nicht erreichbar');
    expect(status.textContent).toContain('Lokale Kopie: nur Lesen');
    expect(status.textContent).toContain('Unbestätigtes Gerät: nur Lesen');
    expect(status.textContent).toContain('2 Tresore konnten nicht synchronisiert werden');
    expect(status.textContent).toContain('symbolon status');
  });

  it('shows "never" before the first sync and keeps working when a sync fails', async () => {
    const { backend, user } = await renderApp({ sync: { lastSync: null } });
    const status = await sidebar().findByRole('status');
    expect(status.textContent).toContain('Noch nicht synchronisiert');
    backend.setFailure('syncNow', 'unavailable');
    await user.click(sidebar().getByRole('button', { name: 'Jetzt synchronisieren' }));
    await waitFor(() => {
      expect(sidebar().getByRole('button', { name: 'Jetzt synchronisieren' })).toBeTruthy();
    });
  });

  it('shows nothing when the status cannot be read', async () => {
    await renderApp({}, (backend) => {
      backend.setFailure('getSyncStatus', 'unavailable');
    });
    expect(sidebar().queryByRole('status')).toBeNull();
  });

  it('shows the items of this device while the first sync runs, then what it brought', async () => {
    const { backend } = await renderApp({ sync: { state: 'syncing', lastSync: null } });
    const overview = vi.spyOn(backend, 'getOverview');
    const list = vi.spyOn(backend, 'listItems');
    const button = await sidebar().findByRole('button', { name: 'Synchronisiere …' });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(sidebar().getByRole('status').textContent).toBe('Synchronisiere …');
    await expectAccessible();
    act(() => {
      backend.endFirstSync(null);
    });
    expect(await sidebar().findByRole('button', { name: 'Jetzt synchronisieren' })).toBeTruthy();
    expect(overview).toHaveBeenCalled();
    expect(list).toHaveBeenCalled();
  });

  it('says on the lock screen why the first sync locked the app again, until the next unlock', async () => {
    const { backend, user } = await renderApp({ sync: { state: 'syncing' } });
    await sidebar().findByRole('button', { name: 'Synchronisiere …' });
    act(() => {
      backend.endFirstSync('unlock-failed');
    });
    expect((await screen.findByRole('alert')).textContent).toBe(de['error.unlock-failed']);
    await user.click(screen.getByRole('button', { name: 'Mit Systemanmeldung entsperren' }));
    await sidebar().findByRole('button', { name: 'Jetzt synchronisieren' });
    await act(() => backend.lock());
    await screen.findByRole('button', { name: 'Mit Systemanmeldung entsperren' });
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('shows a running sync', async () => {
    const { backend, user } = await renderApp();
    vi.spyOn(backend, 'syncNow').mockReturnValue(new Promise(() => undefined));
    await user.click(await sidebar().findByRole('button', { name: 'Jetzt synchronisieren' }));
    expect(sidebar().getByRole('button', { name: 'Synchronisiere …' })).toBeTruthy();
  });
});
