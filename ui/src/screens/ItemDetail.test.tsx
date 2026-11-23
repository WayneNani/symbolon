import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { FakeBackend } from '../backend/fake';
import { sampleData, type FakeData } from '../backend/sample';
import type { VaultSummary } from '../backend/types';
import { REVEAL_TIMEOUT_MS } from '../lib/useReveal';
import { expectAccessible, findInDom, pending, renderApp, renderWithBackend } from '../test/helpers';
import { ItemDetailView } from './ItemDetail';

const PASSWORD = 'Tanne-Fluss-Kompass-81'; // gitleaks:allow (example data)

async function renderDetail(itemId: string, options: { data?: FakeData; prepare?: (backend: FakeBackend) => void } = {}) {
  const backend = new FakeBackend({ locked: false, ...(options.data === undefined ? {} : { data: options.data }) });
  options.prepare?.(backend);
  const vaults: VaultSummary[] = (await new FakeBackend({ locked: false }).getOverview()).vaults;
  const onEdit = vi.fn();
  const onChanged = vi.fn();
  const result = renderWithBackend(
    <main>
      <ItemDetailView key={itemId} itemId={itemId} vaults={vaults} onEdit={onEdit} onChanged={onChanged} />
    </main>,
    backend,
  );
  return { ...result, onEdit, onChanged };
}

const toast = () => screen.getAllByRole('status').at(-1)?.textContent;

describe('ItemDetail', () => {
  it('keeps concealed values out of the DOM until revealed', async () => {
    const user = userEvent.setup();
    await renderDetail('forgejo');
    await screen.findByRole('heading', { name: 'Forgejo' });
    expect(findInDom(PASSWORD)).toEqual({ text: false, attribute: false, formValue: false });
    expect(screen.getByText('alex')).toBeTruthy();

    await user.click(screen.getByRole('button', { name: 'Passwort zeigen' }));
    expect(await screen.findByText(PASSWORD)).toBeTruthy();
    expect(findInDom(PASSWORD)).toEqual({ text: true, attribute: false, formValue: false });
    const hide = screen.getByRole('button', { name: 'Passwort verbergen' });
    expect(hide.getAttribute('aria-pressed')).toBe('true');
    await expectAccessible();

    await user.click(hide);
    expect(findInDom(PASSWORD).text).toBe(false);
  });

  it('hides a revealed value after the timeout', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
    await renderDetail('forgejo');
    await user.click(await screen.findByRole('button', { name: 'Passwort zeigen' }));
    expect(await screen.findByText(PASSWORD)).toBeTruthy();
    act(() => {
      vi.advanceTimersByTime(REVEAL_TIMEOUT_MS);
    });
    expect(findInDom(PASSWORD).text).toBe(false);
  });

  it('hides a revealed value when the window loses focus', async () => {
    const user = userEvent.setup();
    await renderDetail('wifi');
    await user.click(await screen.findByRole('button', { name: 'Passwort zeigen' }));
    expect(await screen.findByText('Kiefer-Regal-47')).toBeTruthy();
    act(() => {
      fireEvent.blur(window);
    });
    expect(findInDom('Kiefer-Regal-47').text).toBe(false);
  });

  it('drops revealed values when the app locks', async () => {
    const { backend, user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: /^Forgejo Favorit/ }));
    await user.click(await screen.findByRole('button', { name: 'Passwort zeigen' }));
    expect(await screen.findByText(PASSWORD)).toBeTruthy();
    await act(async () => {
      await backend.lock();
    });
    expect(findInDom(PASSWORD).text).toBe(false);
    await user.click(screen.getByRole('button', { name: 'Mit Systemanmeldung entsperren' }));
    await screen.findByRole('heading', { name: 'Alle Einträge' });
    expect(findInDom(PASSWORD).text).toBe(false);
  });

  it('reports reveal and copy failures without details', async () => {
    const user = userEvent.setup();
    const { backend } = await renderDetail('forgejo');
    await screen.findByRole('heading', { name: 'Forgejo' });
    backend.setFailure('revealField', 'integrity');
    await user.click(screen.getByRole('button', { name: 'Passwort zeigen' }));
    await waitFor(() => {
      expect(toast()).toContain('Die Prüfung ist fehlgeschlagen.');
    });
    backend.setFailure('copyField', 'locked');
    await user.click(screen.getByRole('button', { name: 'Passwort kopieren' }));
    await waitFor(() => {
      expect(toast()).toBe('Symbolon ist gesperrt.');
    });
  });

  it('copies through the backend and says when the clipboard is cleared', async () => {
    const user = userEvent.setup();
    const { backend } = await renderDetail('forgejo');
    await user.click(await screen.findByRole('button', { name: 'Passwort kopieren' }));
    await waitFor(() => {
      expect(toast()).toBe('Passwort kopiert · wird in 30 s aus der Zwischenablage gelöscht');
    });
    expect(backend.copied).toEqual([{ itemId: 'forgejo', fieldId: 'forgejo-f1' }]);
    expect(findInDom(PASSWORD).text).toBe(false);
  });

  it('shows the TOTP code with a countdown and refreshes it', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(Date.parse('2026-11-20T12:00:10Z'));
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
    const { backend } = await renderDetail('forgejo');
    const first = (await backend.getTotpCode('forgejo')).code;
    const row = (await screen.findByText('noch 20 Sekunden gültig')).closest('div') as HTMLElement;
    expect(row.textContent).toContain(`${first.slice(0, 3)} ${first.slice(3)}`);
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(within(row).getByText('noch 19 Sekunden gültig')).toBeTruthy();
    act(() => {
      vi.advanceTimersByTime(19_000);
    });
    expect(await within(row).findByText('noch 30 Sekunden gültig')).toBeTruthy();

    await user.click(screen.getByRole('button', { name: 'Einmalcode kopieren' }));
    await waitFor(() => {
      expect(toast()).toBe('Einmalcode kopiert · wird in 30 s aus der Zwischenablage gelöscht');
    });
    backend.setFailure('copyTotpCode', 'unavailable');
    await user.click(screen.getByRole('button', { name: 'Einmalcode kopieren' }));
    await waitFor(() => {
      expect(toast()).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
  });

  it('shows a placeholder when the TOTP code cannot be loaded', async () => {
    await renderDetail('hypervisor', {
      prepare: (backend) => {
        backend.setFailure('getTotpCode', 'not-found');
      },
    });
    expect(await screen.findByText('––– –––')).toBeTruthy();
    await waitFor(() => {
      expect(toast()).toBe('Nicht gefunden. Vielleicht wurde der Eintrag gelöscht.');
    });
  });

  it('ignores a TOTP code that arrives after unmount', async () => {
    let resolve: (value: { code: string; period: number; validUntil: number }) => void = () => undefined;
    const { unmount } = await renderDetail('hypervisor', {
      prepare: (backend) => {
        vi.spyOn(backend, 'getTotpCode').mockReturnValue(
          new Promise((r) => {
            resolve = r;
          }),
        );
      },
    });
    await screen.findByRole('heading', { name: 'Hypervisor' });
    unmount();
    await act(async () => {
      resolve({ code: '123456', period: 30, validUntil: Date.now() + 30_000 });
      await Promise.resolve();
    });
    expect(document.body.textContent).not.toContain('123 456');
  });

  it('ignores a TOTP failure after unmount', async () => {
    let reject: (error: Error) => void = () => undefined;
    const { unmount } = await renderDetail('hypervisor', {
      prepare: (backend) => {
        vi.spyOn(backend, 'getTotpCode').mockReturnValue(
          new Promise((_, r) => {
            reject = r;
          }),
        );
      },
    });
    await screen.findByRole('heading', { name: 'Hypervisor' });
    unmount();
    await act(async () => {
      reject(new Error('late'));
      await Promise.resolve();
    });
    expect(document.body.textContent).toBe('');
  });

  it('describes the passkey, opens URLs through the backend and reports failures', async () => {
    const user = userEvent.setup();
    const { backend } = await renderDetail('forgejo');
    expect(await screen.findByText(/gespeichert für git.example.org · zuletzt benutzt vor 6 Stunden/)).toBeTruthy();
    expect(screen.getByText('https://git.example.org')).toBeTruthy();
    expect(document.querySelector('a')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'https://git.example.org im Browser öffnen' }));
    await waitFor(() => {
      expect(backend.opened).toEqual([{ itemId: 'forgejo', urlIndex: 0 }]);
    });
    backend.setFailure('openUrl', 'invalid');
    await user.click(screen.getByRole('button', { name: 'https://git.example.org im Browser öffnen' }));
    await waitFor(() => {
      expect(toast()).toBe('Die Eingaben sind unvollständig oder ungültig.');
    });
  });

  it('describes a passkey that was never used', async () => {
    const data = sampleData(Date.now());
    const bank = data.items.find((item) => item.detail.id === 'bank');
    if (bank?.detail.passkey) {
      bank.detail.passkey.lastUsed = null;
    }
    await renderDetail('bank', { data });
    expect(await screen.findByText('gespeichert für online-banking.example')).toBeTruthy();
    expect(screen.getByText('Telefon-PIN')).toBeTruthy();
    expect(screen.getByText('Nur für dich')).toBeTruthy();
  });

  it('shows notes, tags and attachments', async () => {
    await renderDetail('insurance');
    expect(await screen.findByText(/Hausrat und Haftpflicht/)).toBeTruthy();
    expect(screen.getByText('Verträge')).toBeTruthy();
    expect(screen.getByText('Verlauf · 1 Version')).toBeTruthy();
    expect(screen.getByText('Nur für dich')).toBeTruthy();
  });

  it('lists attachments', async () => {
    await renderDetail('backup-key');
    expect(await screen.findByText('backup-01.key')).toBeTruthy();
    expect(screen.getByText('· 2 KB')).toBeTruthy();
  });

  it('describes shared items', async () => {
    const data = sampleData(Date.now());
    const card = data.items.find((item) => item.detail.id === 'card');
    if (card) {
      card.detail.sharing = { kind: 'people', people: 1 };
    }
    const { unmount } = await renderDetail('card', { data });
    expect(await screen.findByText('Geteilt mit 1 Person')).toBeTruthy();
    unmount();
    await renderDetail('wifi');
    expect(await screen.findByText('Tresor mit 4 Personen')).toBeTruthy();
  });

  it('shows unsupported item types without interpreting them', async () => {
    const { onEdit } = await renderDetail('future');
    expect(await screen.findByRole('heading', { name: 'Eintragstyp nicht unterstützt' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Bearbeiten' })).toBeNull();
    expect(onEdit).not.toHaveBeenCalled();
    await expectAccessible();
  });

  it('offers editing only in writable vaults', async () => {
    const user = userEvent.setup();
    const { onEdit, unmount } = await renderDetail('forgejo');
    await user.click(await screen.findByRole('button', { name: 'Bearbeiten' }));
    expect(onEdit).toHaveBeenCalledWith(expect.objectContaining({ id: 'forgejo' }));
    unmount();
    await renderDetail('netflix');
    await screen.findByRole('heading', { name: 'Netflix' });
    expect(screen.queryByRole('button', { name: 'Bearbeiten' })).toBeNull();
  });

  it('toggles the favourite and reports failures', async () => {
    const user = userEvent.setup();
    const { backend, onChanged } = await renderDetail('netflix');
    await user.click(await screen.findByRole('button', { name: 'Zu Favoriten hinzufügen' }));
    const unfavorite = await screen.findByRole('button', { name: 'Aus Favoriten entfernen' });
    expect(unfavorite.getAttribute('aria-pressed')).toBe('true');
    expect(onChanged).toHaveBeenCalled();
    backend.setFailure('setFavorite', 'unavailable');
    await user.click(unfavorite);
    await waitFor(() => {
      expect(toast()).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
  });

  it('shows loading and error states', async () => {
    const { unmount } = await renderDetail('forgejo', {
      prepare: (b) => {
        vi.spyOn(b, 'getItem').mockReturnValueOnce(pending());
      },
    });
    expect(screen.getByText('Wird geladen …')).toBeTruthy();
    unmount();
    await renderDetail('forgejo', {
      prepare: (b) => {
        b.setFailure('getItem', 'integrity');
      },
    });
    expect((await screen.findByRole('alert')).textContent).toContain('Die Prüfung ist fehlgeschlagen.');
    await expectAccessible();
  });

  it('retries after an error', async () => {
    const user = userEvent.setup();
    const { backend } = await renderDetail('forgejo', {
      prepare: (b) => {
        b.setFailure('getItem', 'unavailable');
      },
    });
    await screen.findByRole('alert');
    backend.setFailure('getItem', null);
    await user.click(screen.getByRole('button', { name: 'Erneut versuchen' }));
    expect(await screen.findByRole('heading', { name: 'Forgejo' })).toBeTruthy();
  });
});
