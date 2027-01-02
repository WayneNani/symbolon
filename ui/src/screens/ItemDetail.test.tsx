import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { FakeBackend } from '../backend/fake';
import { sampleData, type FakeData } from '../backend/sample';
import { BackendError, type VaultSummary } from '../backend/types';
import { REVEAL_TIMEOUT_MS } from '../lib/useReveal';
import { expectAccessible, findInDom, pending, renderApp, renderWithBackend } from '../test/helpers';
import { ItemDetailView } from './ItemDetail';

const PASSWORD = 'Tanne-Fluss-Kompass-81'; // gitleaks:allow (example data)

async function renderDetail(itemId: string, options: { data?: FakeData; prepare?: (backend: FakeBackend) => void; readOnly?: boolean } = {}) {
  const backend = new FakeBackend({ locked: false, ...(options.data === undefined ? {} : { data: options.data }) });
  options.prepare?.(backend);
  const vaults: VaultSummary[] = (await new FakeBackend({ locked: false }).getOverview()).vaults.map((vault) => ({
    ...vault,
    writable: vault.writable && options.readOnly !== true,
  }));
  const onEdit = vi.fn();
  const onChanged = vi.fn();
  const onTrashed = vi.fn();
  const onTag = vi.fn();
  const onPlace = vi.fn();
  const result = renderWithBackend(
    <main>
      <ItemDetailView
        key={itemId}
        itemId={itemId}
        vaults={vaults}
        onEdit={onEdit}
        onChanged={onChanged}
        onTag={onTag}
        onPlace={onPlace}
        onTransfer={vi.fn()}
        onTrashed={onTrashed}
      />
    </main>,
    backend,
  );
  return { ...result, onEdit, onChanged, onTag, onPlace, onTrashed };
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
    const get = vi.spyOn(backend, 'getTotpCode');
    const row = (await screen.findByText('noch 20 Sekunden gültig')).closest('div') as HTMLElement;
    expect(row.textContent).toContain(`${first.slice(0, 3)} ${first.slice(3)}`);
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(within(row).getByText('noch 19 Sekunden gültig')).toBeTruthy();
    expect(get).toHaveBeenCalledTimes(1); // a valid code is not fetched again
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

  it('opens URLs through the backend and reports failures', async () => {
    const user = userEvent.setup();
    const { backend } = await renderDetail('forgejo');
    expect(await screen.findByText('https://git.example.org')).toBeTruthy();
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

  it('shows whose passkey it is and removes it only after a warning', async () => {
    const user = userEvent.setup();
    const { backend, onChanged } = await renderDetail('forgejo');
    expect(await screen.findByText('git.example.org')).toBeTruthy();
    expect(screen.getByText('alex · gespeichert in Symbolon')).toBeTruthy();
    const click = async (name: string) => {
      await user.click(screen.getByRole('button', { name: 'Passkey entfernen' }));
      const dialog = await screen.findByRole('dialog', { name: 'Passkey entfernen?' });
      expect(within(dialog).getByText(/bei git.example.org nicht mehr anmelden. Prüfe vorher/)).toBeTruthy();
      expect(within(dialog).getByText(/kommt der ganze Eintrag von damals zurück, auch das alte Passwort/)).toBeTruthy();
      await expectAccessible();
      await user.click(within(dialog).getByRole('button', { name }));
    };
    await click('Abbrechen');
    expect((await backend.getItem('forgejo')).passkey).not.toBeNull();

    backend.setFailure('removePasskey', 'unavailable');
    await click('Entfernen');
    await waitFor(() => {
      expect(toast()).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
    backend.setFailure('removePasskey', null);
    await click('Entfernen');
    await waitFor(() => {
      expect(toast()).toBe('Passkey für git.example.org entfernt');
    });
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'Passkey entfernen' })).toBeNull();
    });
    expect(screen.queryByText(/gespeichert in Symbolon/)).toBeNull();
    expect(onChanged).toHaveBeenCalledTimes(1);
  });

  it('shows a passkey without an account, and offers nothing in a read-only vault', async () => {
    const data = sampleData(Date.now());
    const netflix = data.items.find((item) => item.detail.id === 'netflix');
    if (netflix) {
      netflix.detail.passkey = { rpId: 'netflix.example', userName: null };
    }
    const first = await renderDetail('netflix', { data });
    expect(await screen.findByText('gespeichert in Symbolon')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Passkey entfernen' })).toBeNull();
    first.unmount();
    await renderDetail('bank', { data });
    expect(await screen.findByText('online-banking.example')).toBeTruthy();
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

  it('lists attachments with media type and size', async () => {
    const { unmount } = await renderDetail('backup-key');
    expect(await screen.findByText('backup-01.key')).toBeTruthy();
    expect(screen.getByText('application/octet-stream · 2 kB')).toBeTruthy();
    unmount();
    await renderDetail('insurance');
    const section = await screen.findByRole('region', { name: 'Anhänge' });
    expect(within(section).getByText('application/pdf · 482,1 kB')).toBeTruthy();
    expect(within(section).getByText('image/jpeg · 1,8 MB')).toBeTruthy();
    await expectAccessible();
  });

  it('adds an attachment through the backend file picker', async () => {
    const user = userEvent.setup();
    const { backend } = await renderDetail('forgejo');
    const section = await screen.findByRole('region', { name: 'Anhänge' });
    expect(within(section).getByText('Noch keine Anhänge.')).toBeTruthy();
    await user.click(within(section).getByRole('button', { name: 'Anhang hinzufügen' }));
    expect(await within(section).findByText('dokument-1.pdf')).toBeTruthy();
    expect(within(section).getByText('application/pdf · 150 kB')).toBeTruthy();
    expect(toast()).toBe('„dokument-1.pdf“ hinzugefügt');
    expect(screen.getByRole('button', { name: 'Verlauf · 5 Versionen' })).toBeTruthy();

    backend.cancelDialogs = true;
    await user.click(within(section).getByRole('button', { name: 'Anhang hinzufügen' }));
    await act(async () => {
      await Promise.resolve();
    });
    expect(within(section).queryByText('dokument-2.pdf')).toBeNull();

    backend.cancelDialogs = false;
    backend.setFailure('addAttachment', 'quota');
    await user.click(within(section).getByRole('button', { name: 'Anhang hinzufügen' }));
    await waitFor(() => {
      expect(toast()).toBe('Ein Limit ist erreicht: zu viele Abrufe in kurzer Zeit (später erneut versuchen) oder der Speicherplatz für Anhänge auf dem Server ist aufgebraucht.');
    });
  });

  it('saves an attachment, and says why when it was not saved', async () => {
    const user = userEvent.setup();
    const { backend } = await renderDetail('insurance');
    const save = await screen.findByRole('button', { name: '„police-hausrat.pdf“ speichern' });
    await user.click(save);
    await waitFor(() => {
      expect(toast()).toBe('„police-hausrat.pdf“ gespeichert');
    });
    expect(backend.saved).toEqual([{ itemId: 'insurance', attachmentId: 'insurance-police-hausrat.pdf' }]);

    backend.setFailure('saveAttachment', 'withheld');
    await user.click(save);
    await waitFor(() => {
      expect(toast()).toBe(
        '„police-hausrat.pdf“ wurde nicht gespeichert. Der Server hat Daten zurückgehalten, die vorhanden sein müssten. Es wurde nichts übernommen.',
      );
    });
    backend.setFailure('saveAttachment', 'integrity');
    await user.click(save);
    await waitFor(() => {
      expect(toast()).toContain('„police-hausrat.pdf“ wurde nicht gespeichert. Die Prüfung ist fehlgeschlagen.');
    });
  });

  it('does nothing when the save dialog is cancelled', async () => {
    const user = userEvent.setup();
    const { backend } = await renderDetail('insurance', {
      prepare: (b) => {
        b.cancelDialogs = true;
      },
    });
    await user.click(await screen.findByRole('button', { name: '„police-hausrat.pdf“ speichern' }));
    await act(async () => {
      await Promise.resolve();
    });
    expect(toast()).toBe('');
    expect(backend.saved).toEqual([]);
  });

  it('removes an attachment only after confirmation', async () => {
    const user = userEvent.setup();
    const { backend } = await renderDetail('insurance');
    await user.click(await screen.findByRole('button', { name: '„police-hausrat.pdf“ entfernen' }));
    const dialog = await screen.findByRole('dialog', { name: 'Anhang „police-hausrat.pdf“ entfernen?' });
    expect(within(dialog).getByText(/Frühere Versionen im Verlauf enthalten ihn weiterhin/)).toBeTruthy();
    expect(document.activeElement).toBe(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    await expectAccessible();
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(screen.getByText('police-hausrat.pdf')).toBeTruthy();

    await user.click(screen.getByRole('button', { name: '„police-hausrat.pdf“ entfernen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Entfernen' }));
    await waitFor(() => {
      expect(screen.queryByText('police-hausrat.pdf')).toBeNull();
    });
    expect(toast()).toBe('„police-hausrat.pdf“ entfernt');
    expect((await backend.getItem('insurance')).attachments).toHaveLength(1);

    backend.setFailure('removeAttachment', 'unavailable');
    await user.click(screen.getByRole('button', { name: '„schadensfoto.jpg“ entfernen' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Entfernen' }));
    await waitFor(() => {
      expect(toast()).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
    expect(screen.getByText('schadensfoto.jpg')).toBeTruthy();
  });

  it('offers only saving in read-only vaults and no attachments for TOTP items', async () => {
    const data = sampleData(Date.now());
    const netflix = data.items.find((item) => item.detail.id === 'netflix');
    const hypervisor = data.items.find((item) => item.detail.id === 'hypervisor');
    const mail = data.items.find((item) => item.detail.id === 'mail');
    if (netflix && hypervisor && mail) {
      netflix.detail.attachments = [{ id: 'n1', name: 'abo.pdf', mediaType: 'application/pdf', size: 10 }];
      hypervisor.detail.type = 'totp';
      mail.detail.type = 'totp';
      mail.detail.attachments = [{ id: 'm1', name: 'alt.txt', mediaType: 'text/plain', size: 10 }];
    }
    const first = await renderDetail('netflix', { data });
    const section = await screen.findByRole('region', { name: 'Anhänge' });
    expect(within(section).getByText('10 Byte', { exact: false })).toBeTruthy();
    expect(within(section).getByRole('button', { name: '„abo.pdf“ speichern' })).toBeTruthy();
    expect(within(section).queryByRole('button', { name: /entfernen/ })).toBeNull();
    expect(within(section).queryByRole('button', { name: 'Anhang hinzufügen' })).toBeNull();
    first.unmount();

    const second = await renderDetail('hypervisor', { data });
    await screen.findByRole('heading', { name: 'Hypervisor' });
    expect(screen.queryByRole('region', { name: 'Anhänge' })).toBeNull();
    second.unmount();

    await renderDetail('mail', { data });
    const mailSection = await screen.findByRole('region', { name: 'Anhänge' });
    expect(within(mailSection).getByRole('button', { name: '„alt.txt“ entfernen' })).toBeTruthy();
    expect(within(mailSection).queryByRole('button', { name: 'Anhang hinzufügen' })).toBeNull();
  });

  it('moves an item to the trash in writable vaults', async () => {
    const user = userEvent.setup();
    const { backend, onTrashed } = await renderDetail('bank');
    backend.setFailure('trashItems', 'unavailable');
    await user.click(await screen.findByRole('button', { name: 'In den Papierkorb' }));
    await waitFor(() => {
      expect(toast()).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
    expect(onTrashed).not.toHaveBeenCalled();
    backend.setFailure('trashItems', null);
    await user.click(screen.getByRole('button', { name: 'In den Papierkorb' }));
    await waitFor(() => {
      expect(onTrashed).toHaveBeenCalled();
    });
    expect(toast()).toBe('„Bank“ in den Papierkorb verschoben');
    expect((await backend.listTrash())[0]?.id).toBe('bank');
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

  it('offers Auto-Type for logins only', async () => {
    for (const [itemId, offered] of [['forgejo', true], ['wifi', false]] as const) {
      const { backend, unmount } = await renderDetail(itemId);
      unmount();
      await backend.autoType!.setEnabled(true);
      const again = renderWithBackend(
        <ItemDetailView itemId={itemId} vaults={[]} onEdit={vi.fn()} onChanged={vi.fn()} onTrashed={vi.fn()} onTag={vi.fn()} onPlace={vi.fn()} onTransfer={vi.fn()} />,
        backend,
      );
      await screen.findByRole('heading', { level: 2 });
      if (offered) {
        expect(await screen.findByRole('region', { name: 'Auto-Type' })).toBeTruthy();
      } else {
        expect(screen.queryByRole('region', { name: 'Auto-Type' })).toBeNull();
      }
      again.unmount();
    }
  });

  it('names the group an item is shared with', async () => {
    const data = sampleData(Date.now());
    data.items.find((item) => item.detail.id === 'card')!.detail.sharing = { kind: 'group', name: 'Ops', members: 3 };
    await renderDetail('card', { data });
    expect(await screen.findByText('Gruppe Ops · 3 Personen')).toBeTruthy();
  });

  it('shows unsupported item types without interpreting them', async () => {
    const { onEdit } = await renderDetail('future');
    expect(await screen.findByRole('heading', { name: 'Eintragstyp nicht unterstützt' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Bearbeiten' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'In den Papierkorb' })).toBeNull();
    expect(screen.queryByRole('button', { name: /^Verlauf/ })).toBeNull();
    expect(screen.getByText('Verlauf · 1 Version')).toBeTruthy();
    expect(screen.queryByRole('region', { name: 'Anhänge' })).toBeNull();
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
    expect(screen.queryByRole('button', { name: 'In den Papierkorb' })).toBeNull();
    expect(screen.queryByRole('region', { name: 'Anhänge' })).toBeNull();
  });

  it('turns the star at once, once, and back when that fails', async () => {
    const user = userEvent.setup();
    const { backend, onChanged } = await renderDetail('netflix');
    const set = vi.spyOn(backend, 'setFavorites');
    await user.click(await screen.findByRole('button', { name: 'Zu Favoriten hinzufügen' }));
    await waitFor(() => {
      expect(onChanged).toHaveBeenCalledTimes(1);
    });
    const star = screen.getByRole('button', { name: 'Aus Favoriten entfernen' });
    expect(star.getAttribute('aria-pressed')).toBe('true');
    await waitFor(() => {
      expect(star.getAttribute('aria-disabled')).toBe('false');
    });

    let refuse: (error: BackendError) => void = () => undefined;
    for (const [code, message] of [
      ['unavailable', 'Der Dienst ist gerade nicht erreichbar.'],
      ['invalid', 'Mehr als 1000 Favoriten gehen nicht.'],
    ] as const) {
      set.mockReset().mockReturnValueOnce(
        new Promise((_, reject) => {
          refuse = reject;
        }),
      );
      await user.click(star);
      expect(star.getAttribute('aria-pressed')).toBe('false');
      await user.click(star);
      expect(set.mock.calls).toEqual([[['netflix'], false]]);
      act(() => {
        refuse(new BackendError(code));
      });
      await waitFor(() => {
        expect(toast()).toBe(message);
      });
      expect(star.getAttribute('aria-pressed')).toBe('true');
    }
  });

  it('says why the star is blocked without a writable personal vault', async () => {
    const user = userEvent.setup();
    const { backend } = await renderDetail('forgejo', { readOnly: true });
    const set = vi.spyOn(backend, 'setFavorites');
    const star = await screen.findByRole('button', { name: 'Aus Favoriten entfernen' });
    await user.click(star);
    expect(set).not.toHaveBeenCalled();
    expect(star.getAttribute('data-tip')).toBe('Geht nur online und mit bestätigtem Gerät');
    await expectAccessible();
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

describe('ItemDetail without a modification time', () => {
  it('names the author only', async () => {
    const data = sampleData(Date.now());
    const first = data.items[0];
    if (first === undefined) {
      throw new Error('sample data empty');
    }
    first.detail.lastModified = { by: 'alice', device: '', at: null };
    await renderDetail(first.detail.id, { data });
    expect(await screen.findByText(/zuletzt geändert von alice$/)).toBeTruthy();
  });
});
