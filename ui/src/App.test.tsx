import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App, ErrorBoundary } from './App';
import { FakeBackend } from './backend/fake';
import { BackendError, type UnlockMethod } from './backend/types';
import { de, type Messages } from './i18n';
import { expectAccessible, pending, renderApp } from './test/helpers';

describe('App', () => {
  it('shows a loading state until app info and lock state arrive', () => {
    const backend = new FakeBackend();
    vi.spyOn(backend, 'getAppInfo').mockReturnValue(pending());
    render(<App backend={backend} />);
    expect(screen.getByRole('status').textContent).toBe('Wird geladen …');
  });

  it('shows an error with retry when the backend is unavailable', async () => {
    const backend = new FakeBackend();
    backend.setFailure('getLockState', 'unavailable');
    const user = userEvent.setup();
    render(<App backend={backend} />);
    expect((await screen.findByRole('alert')).textContent).toContain('Der Dienst ist gerade nicht erreichbar.');
    await expectAccessible();
    backend.setFailure('getLockState', null);
    await user.click(screen.getByRole('button', { name: 'Erneut versuchen' }));
    expect(await screen.findByRole('heading', { name: 'Symbolon ist gesperrt' })).toBeTruthy();
  });

  it('marks the preview build', async () => {
    render(<App backend={new FakeBackend()} />);
    expect(await screen.findByText('Vorschau mit Beispieldaten – nicht für echte Geheimnisse')).toBeTruthy();
  });

  it('follows lock events from the backend and unlocks again', async () => {
    const { backend, user } = await renderApp();
    await act(async () => {
      await backend.lock();
    });
    expect(screen.getByRole('heading', { name: 'Symbolon ist gesperrt' })).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'Alle Einträge' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Mit Systemanmeldung entsperren' }));
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
  });

  it('accepts another message catalogue', async () => {
    const en: Messages = { ...de, 'meta.locale': 'en-GB', 'lock.title': 'Symbolon is locked' };
    render(<App backend={new FakeBackend()} messages={en} />);
    expect(await screen.findByRole('heading', { name: 'Symbolon is locked' })).toBeTruthy();
  });
});

describe('LockScreen', () => {
  it.each<[UnlockMethod, string]>([
    ['touch-id', 'Mit Touch ID oder Passwort entsperren'],
    ['windows-hello', 'Mit Windows Hello entsperren'],
    ['polkit', 'Mit Systemanmeldung entsperren'],
    ['security-key', 'Mit Sicherheitsschlüssel entsperren'],
  ])('offers the platform method %s', async (unlockMethod, label) => {
    render(<App backend={new FakeBackend({ info: { unlockMethod } })} />);
    const button = await screen.findByRole('button', { name: label });
    expect(document.activeElement).toBe(button);
  });

  it('is accessible', async () => {
    render(<App backend={new FakeBackend()} />);
    await screen.findByRole('heading', { name: 'Symbolon ist gesperrt' });
    await expectAccessible();
  });

  it('shows why unlocking failed and allows another attempt', async () => {
    const backend = new FakeBackend();
    const user = userEvent.setup();
    render(<App backend={backend} />);
    const button = await screen.findByRole('button', { name: 'Mit Systemanmeldung entsperren' });

    backend.setFailure('unlock', 'cancelled');
    await user.click(button);
    expect((await screen.findByRole('alert')).textContent).toBe('Abgebrochen.');

    backend.setFailure('unlock', 'unlock-failed');
    await user.click(screen.getByRole('button', { name: 'Mit Systemanmeldung entsperren' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Entsperren fehlgeschlagen. Bitte erneut versuchen.');
    // Giving up the local state is offered only when it is gone, never after another failure.
    expect(screen.queryByRole('button', { name: 'Neu beginnen …' })).toBeNull();
  });

  it('does not offer a new state after another failure of the security key', async () => {
    const backend = new FakeBackend({ securityKey: { keys: 1, keyStoreCopy: false } });
    vi.spyOn(backend.securityKey as NonNullable<typeof backend.securityKey>, 'unlockWithSecurityKey').mockRejectedValue(new BackendError('security-key'));
    const user = userEvent.setup();
    render(<App backend={backend} />);
    await user.click(await screen.findByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' }));
    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Neu beginnen …' })).toBeNull();
  });

  it('starts a new state only after a question when the state of the device is gone', async () => {
    const backend = new FakeBackend({ info: { preview: false } });
    backend.stateMissing = true;
    const user = userEvent.setup();
    render(<App backend={backend} />);
    const unlock = await screen.findByRole('button', { name: 'Mit Systemanmeldung entsperren' });
    expect(screen.queryByRole('button', { name: 'Neu beginnen …' })).toBeNull();
    await user.click(unlock);
    expect((await screen.findByRole('alert')).textContent).toMatch(/^Der lokale Zustand dieses Geräts fehlt\./);
    await user.click(screen.getByRole('button', { name: 'Neu beginnen …' }));
    const dialog = await screen.findByRole('dialog', { name: 'Mit dem Stand des Servers neu beginnen?' });
    await expectAccessible();
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    expect(backend.stateMissing).toBe(true);
    await user.click(screen.getByRole('button', { name: 'Neu beginnen …' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Neu beginnen' }));
    expect(await screen.findByText(/^Entsperre jetzt\./)).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Mit Systemanmeldung entsperren' }));
    expect(await screen.findByText('Unbestätigtes Gerät: nur Lesen')).toBeTruthy();
  });

  it('does not offer a new state once the file is back', async () => {
    const backend = new FakeBackend({ securityKey: { keys: 1, keyStoreCopy: false } });
    vi.spyOn(backend.securityKey as NonNullable<typeof backend.securityKey>, 'unlockWithSecurityKey').mockRejectedValue(
      new BackendError('state-missing'),
    );
    const user = userEvent.setup();
    render(<App backend={backend} />);
    await user.click(await screen.findByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' }));
    await user.click(await screen.findByRole('button', { name: 'Neu beginnen …' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Neu beginnen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(screen.queryByText(/^Entsperre jetzt\./)).toBeNull(); // the backend refused: the state is there
  });

  it('shows that the vault is being unlocked, with no button to press again', async () => {
    const backend = new FakeBackend();
    vi.spyOn(backend, 'unlock').mockReturnValue(pending());
    const user = userEvent.setup();
    render(<App backend={backend} />);
    await user.click(await screen.findByRole('button', { name: 'Mit Systemanmeldung entsperren' }));
    expect(screen.getByText('Tresor wird entsperrt …')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Mit Systemanmeldung entsperren' })).toBeNull();
    await expectAccessible();
  });
});

describe('ErrorBoundary', () => {
  it('shows a neutral message instead of the error and can reset', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    let explode = true;
    function Bomb() {
      if (explode) {
        throw new Error('secret detail');
      }
      return <p>wieder da</p>;
    }
    const user = userEvent.setup();
    render(
      <ErrorBoundary>
        <Bomb />
      </ErrorBoundary>,
    );
    const alert = screen.getByRole('alert');
    expect(alert.textContent).toContain('Ein unerwarteter Fehler ist aufgetreten');
    expect(alert.textContent).not.toContain('secret detail');
    await expectAccessible();
    explode = false;
    await user.click(screen.getByRole('button', { name: 'Ansicht neu laden' }));
    expect(screen.getByText('wieder da')).toBeTruthy();
  });
});

describe('main entry', () => {
  it('mounts the preview into #root', async () => {
    const root = document.createElement('div');
    root.id = 'root';
    document.body.append(root);
    await import('./main');
    await waitFor(() => {
      expect(root.textContent).toContain('Symbolon ist gesperrt');
    });
    root.remove();
  });

  it('does nothing without #root', async () => {
    vi.resetModules();
    const main = await import('./main');
    expect(document.body.textContent).toBe('');
    expect(typeof main.mount).toBe('function');
  });
});

describe('desktop entry', () => {
  it('mounts the app on the Wails bindings into #root', async () => {
    vi.resetModules();
    const fake = new FakeBackend({ locked: true, info: { preview: false } });
    const methods = (await import('./backend/desktop-methods.json')).default;
    const bound: Record<string, (...args: unknown[]) => Promise<unknown>> = {};
    for (const name of methods) {
      const method = (name.charAt(0).toLowerCase() + name.slice(1)) as keyof FakeBackend;
      bound[name] = (...args: unknown[]) => (fake[method] as (...a: unknown[]) => Promise<unknown>).apply(fake, args);
    }
    const root = document.createElement('div');
    root.id = 'root';
    document.body.append(root);
    Object.assign(window, {
      go: { vaultapp: { Bindings: bound } },
      runtime: { EventsOn: () => () => undefined },
    });
    await import('./entries/desktop');
    await waitFor(() => {
      expect(root.textContent).toContain('Symbolon ist gesperrt');
    });
    root.remove();
    Reflect.deleteProperty(window, 'go');
    Reflect.deleteProperty(window, 'runtime');
  });

  it('does nothing without #root', async () => {
    vi.resetModules();
    const entry = await import('./entries/desktop');
    expect(typeof entry.mountDesktop).toBe('function');
  });
});
