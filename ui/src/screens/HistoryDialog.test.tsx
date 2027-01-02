import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { FakeBackend } from '../backend/fake';
import type { DiffEntry } from '../backend/types';
import { REVEAL_TIMEOUT_MS } from '../lib/useReveal';
import { expectAccessible, findInDom, pending, renderApp, renderWithBackend } from '../test/helpers';
import { ItemDetailView } from './ItemDetail';

const OLD_PASSWORD = 'Moos-Laterne-Regal-12'; // gitleaks:allow (example data)
const PASSWORD = 'Tanne-Fluss-Kompass-81'; // gitleaks:allow (example data)
const OLD_NOTES = 'Zugang für den Admin-Bereich';

async function openHistory(
  itemId = 'forgejo',
  prepare: (backend: FakeBackend) => void = () => undefined,
  user = userEvent.setup(),
) {
  const backend = new FakeBackend({ locked: false });
  prepare(backend);
  const vaults = (await new FakeBackend({ locked: false }).getOverview()).vaults;
  renderWithBackend(
    <main>
      <ItemDetailView itemId={itemId} vaults={vaults} onEdit={vi.fn()} onChanged={vi.fn()} onTrashed={vi.fn()} onTag={vi.fn()} onPlace={vi.fn()} onTransfer={vi.fn()} />
    </main>,
    backend,
  );
  await user.click(await screen.findByRole('button', { name: /^Verlauf · / }));
  const dialog = await screen.findByRole('dialog', { name: /^Verlauf von / });
  return { backend, user, dialog: within(dialog) };
}

const rows = (list: HTMLElement) => within(list).getAllByRole('listitem').map((li) => li.textContent);
const diffList = () => within(screen.getByRole('region', { name: /^Von Version/ })).getByRole('list');
const toast = () => screen.getAllByRole('status').at(-1)?.textContent;

describe('HistoryDialog', () => {
  it('lists the versions with author, kind of change, changed paths and the current marker', async () => {
    const { dialog } = await openHistory();
    const versions = within(await dialog.findByRole('region', { name: 'Versionen' })).getByRole('list');
    expect(rows(versions)).toEqual([
      'Version 4aktuellgeändert · von SamFeld',
      'Version 3geändert · von SamFeldPasskeyTagVergleichen',
      'Version 2geändert · von AlexWebseiteNotizenEinmalcodeTagVergleichen',
      'Version 1angelegt · von AlexVergleichen',
    ]);
    expect(dialog.queryByRole('button', { name: 'Version 4 mit der aktuellen Version vergleichen' })).toBeNull();
    expect(dialog.getByText('Wähle eine ältere Version, um sie mit der aktuellen Version zu vergleichen.')).toBeTruthy();
    expect(dialog.queryByRole('alert')).toBeNull();
    await expectAccessible();
  });

  it('shows the diff to the current version with secret values masked', async () => {
    const { dialog, user } = await openHistory();
    const compare = await dialog.findByRole('button', { name: 'Version 1 mit der aktuellen Version vergleichen' });
    await user.click(compare);
    expect(compare.getAttribute('aria-pressed')).toBe('true');
    expect(await dialog.findByRole('heading', { name: 'Von Version 1 zur aktuellen Version 4' })).toBeTruthy();
    await waitFor(() => {
      expect(rows(diffList())).toEqual([
        '−Webseite entfernthttp://git.example.org',
        '+Webseite hinzugefügthttps://git.example.org',
        '~Passwort geändert••••••••verborgen',
        '−Notizen entfernt••••••••verborgen',
        '+Einmalcode hinzugefügtgeändert (geheim)',
        '+Passkey hinzugefügtgeändert (geheim)',
      ]);
    });
    for (const secret of [OLD_PASSWORD, PASSWORD, OLD_NOTES]) {
      expect(findInDom(secret)).toEqual({ text: false, attribute: false, formValue: false });
    }
    expect(dialog.queryByRole('button', { name: 'Einmalcode zeigen' })).toBeNull();
    expect(dialog.queryByRole('button', { name: 'Passkey zeigen' })).toBeNull();
    await expectAccessible();
  });

  it('names changed SSH agent rules and agent rights without a way to reveal them', async () => {
    const { dialog, user } = await openHistory('forgejo', (backend) => {
      const entry = { fieldKind: null, label: null, kind: 'changed', secret: true, old: null, new: null } as const;
      vi.spyOn(backend, 'getDiff').mockResolvedValue([
        { ...entry, id: '0', path: 'ssh' },
        { ...entry, id: '1', path: 'agent' },
      ]);
    });
    await user.click(await dialog.findByRole('button', { name: 'Version 1 mit der aktuellen Version vergleichen' }));
    await waitFor(() => {
      expect(rows(diffList())).toEqual([
        '~Regeln für den SSH-Agenten geändertgeändert (geheim)',
        '~Rechte des Agenten geändertgeändert (geheim)',
      ]);
    });
    expect(within(diffList()).queryByRole('button')).toBeNull();
  });

  it('reveals a secret change on request and hides it again', async () => {
    const { dialog, user, backend } = await openHistory();
    const reveal = vi.spyOn(backend, 'revealDiffValue');
    await user.click(await dialog.findByRole('button', { name: 'Version 1 mit der aktuellen Version vergleichen' }));
    await user.click(await dialog.findByRole('button', { name: 'Passwort zeigen' }));
    expect(await dialog.findByText(OLD_PASSWORD)).toBeTruthy();
    expect(reveal).toHaveBeenCalledWith('forgejo', 1, 4, 'field-2');
    expect(findInDom(OLD_PASSWORD)).toEqual({ text: true, attribute: false, formValue: false });
    expect(findInDom(PASSWORD)).toEqual({ text: true, attribute: false, formValue: false });
    expect(rows(diffList())[2]).toBe(`~Passwort geändert${OLD_PASSWORD} →  wird zu ${PASSWORD}`);
    await expectAccessible();
    await user.click(dialog.getByRole('button', { name: 'Passwort verbergen' }));
    expect(findInDom(OLD_PASSWORD).text).toBe(false);
    expect(findInDom(PASSWORD).text).toBe(false);

    await user.click(dialog.getByRole('button', { name: 'Notizen zeigen' }));
    expect(await dialog.findByText(OLD_NOTES)).toBeTruthy();
    act(() => {
      fireEvent.blur(window);
    });
    expect(findInDom(OLD_NOTES).text).toBe(false);
  });

  it('hides a revealed change after the timeout and when another version is chosen', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
    const { dialog } = await openHistory('forgejo', () => undefined, user);
    await user.click(await dialog.findByRole('button', { name: 'Version 1 mit der aktuellen Version vergleichen' }));
    await user.click(await dialog.findByRole('button', { name: 'Passwort zeigen' }));
    expect(await dialog.findByText(OLD_PASSWORD)).toBeTruthy();
    act(() => {
      vi.advanceTimersByTime(REVEAL_TIMEOUT_MS);
    });
    expect(findInDom(OLD_PASSWORD).text).toBe(false);

    await user.click(dialog.getByRole('button', { name: 'Passwort zeigen' }));
    expect(await dialog.findByText(OLD_PASSWORD)).toBeTruthy();
    await user.click(dialog.getByRole('button', { name: 'Version 2 mit der aktuellen Version vergleichen' }));
    expect(await dialog.findByRole('heading', { name: 'Von Version 2 zur aktuellen Version 4' })).toBeTruthy();
    expect(findInDom(OLD_PASSWORD).text).toBe(false);
  });

  it('drops revealed changes when the app locks', async () => {
    const { backend, user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: /^Forgejo Favorit/ }));
    await user.click(await screen.findByRole('button', { name: 'Verlauf · 4 Versionen' }));
    const dialog = within(await screen.findByRole('dialog'));
    await user.click(await dialog.findByRole('button', { name: 'Version 3 mit der aktuellen Version vergleichen' }));
    await user.click(await dialog.findByRole('button', { name: 'Passwort zeigen' }));
    expect(await dialog.findByText('Fluss-Anker-Wolke-55')).toBeTruthy();
    await act(async () => {
      await backend.lock();
    });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(findInDom('Fluss-Anker-Wolke-55').text).toBe(false);
  });

  it('reports a failed reveal without details', async () => {
    const { dialog, user, backend } = await openHistory();
    await user.click(await dialog.findByRole('button', { name: 'Version 1 mit der aktuellen Version vergleichen' }));
    backend.setFailure('revealDiffValue', 'locked');
    await user.click(await dialog.findByRole('button', { name: 'Passwort zeigen' }));
    await waitFor(() => {
      expect(toast()).toBe('Symbolon ist gesperrt.');
    });
    expect(dialog.getByRole('button', { name: 'Passwort zeigen' }).getAttribute('aria-pressed')).toBe('false');
  });

  it('warns when the server withheld older versions', async () => {
    const { dialog, user } = await openHistory('hypervisor');
    expect((await dialog.findByRole('alert')).textContent).toBe(
      'Der Server hat ältere Versionen zurückgehalten. Angezeigt werden nur die Versionen, die geprüft werden konnten.',
    );
    const versions = within(dialog.getByRole('region', { name: 'Versionen' })).getByRole('list');
    expect(rows(versions)).toEqual(['Version 3aktuellgeändert · von AlexWebseite', 'Version 2geändert · von SamTitelWebseiteVergleichen']);
    await user.click(dialog.getByRole('button', { name: 'Version 2 mit der aktuellen Version vergleichen' }));
    await waitFor(() => {
      expect(rows(diffList())).toEqual([
        '−Webseite entfernthttps://hv.example.org',
        '+Webseite hinzugefügthttps://hv.example.org:8006',
      ]);
    });
    await expectAccessible();
  });

  it('copes with a history without a current version', async () => {
    const { dialog } = await openHistory('forgejo', (backend) => {
      vi.spyOn(backend, 'getHistory').mockResolvedValue({ versions: [], withheld: true });
    });
    expect(await dialog.findByRole('alert')).toBeTruthy();
    expect(within(dialog.getByRole('region', { name: 'Versionen' })).queryAllByRole('listitem')).toEqual([]);
  });

  it('shows changes of the type, unlabelled fields and the trash marker', async () => {
    const entry = (partial: Partial<DiffEntry>): DiffEntry => ({
      id: 'x',
      path: 'field',
      fieldKind: null,
      label: null,
      kind: 'changed',
      secret: false,
      old: null,
      new: null,
      ...partial,
    });
    const { dialog, user } = await openHistory('forgejo', (backend) => {
      vi.spyOn(backend, 'getDiff').mockResolvedValue([
        entry({ id: 'a', path: 'type', old: 'login', new: 'spaceship' }),
        entry({ id: 'b', kind: 'added', new: 'x' }),
        entry({ id: 'c', fieldKind: 'text', label: 'Raum', kind: 'removed', old: 'A' }),
        entry({ id: 'd', fieldKind: 'email', old: 'a@example.org', new: 'b@example.org' }),
        entry({ id: 'e', path: 'trashed', kind: 'added' }),
        entry({ id: 'f', path: 'trashed', kind: 'removed' }),
      ]);
    });
    await user.click(await dialog.findByRole('button', { name: 'Version 3 mit der aktuellen Version vergleichen' }));
    await waitFor(() => {
      expect(rows(diffList())).toEqual([
        '~Typ geändertLogin →  wird zu spaceship',
        '+Feld hinzugefügtx',
        '−Raum entferntA',
        '~E-Mail geänderta@example.org →  wird zu b@example.org',
        '+Papierkorb hinzugefügtin den Papierkorb verschoben',
        '−Papierkorb entferntwiederhergestellt',
      ]);
    });
  });

  it('says when two versions do not differ', async () => {
    const { dialog, user } = await openHistory('forgejo', (backend) => {
      vi.spyOn(backend, 'getDiff').mockResolvedValue([]);
    });
    await user.click(await dialog.findByRole('button', { name: 'Version 3 mit der aktuellen Version vergleichen' }));
    expect(await dialog.findByText('Keine Unterschiede.')).toBeTruthy();
  });

  it('shows loading and error states of history and diff with retry', async () => {
    const getHistory = vi.fn<FakeBackend['getHistory']>();
    const { dialog, user, backend } = await openHistory('forgejo', (b) => {
      getHistory.mockImplementation(() => pending());
      vi.spyOn(b, 'getHistory').mockImplementationOnce(getHistory);
      b.setFailure('getDiff', 'withheld');
    });
    expect(dialog.getByText('Wird geladen …')).toBeTruthy();
    await user.click(dialog.getByRole('button', { name: 'Schließen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });

    backend.setFailure('getHistory', 'unavailable');
    await user.click(screen.getByRole('button', { name: 'Verlauf · 4 Versionen' }));
    const errorDialog = within(await screen.findByRole('dialog'));
    expect((await errorDialog.findByRole('alert')).textContent).toContain('Der Dienst ist gerade nicht erreichbar.');
    backend.setFailure('getHistory', null);
    await user.click(errorDialog.getByRole('button', { name: 'Erneut versuchen' }));

    await user.click(await errorDialog.findByRole('button', { name: 'Version 1 mit der aktuellen Version vergleichen' }));
    expect((await errorDialog.findByRole('alert')).textContent).toContain('Der Server hat Daten zurückgehalten');
    await expectAccessible();
    backend.setFailure('getDiff', null);
    vi.spyOn(backend, 'getDiff').mockReturnValueOnce(pending());
    await user.click(errorDialog.getByRole('button', { name: 'Erneut versuchen' }));
    expect(await errorDialog.findByText('Wird geladen …')).toBeTruthy();
  });
});
