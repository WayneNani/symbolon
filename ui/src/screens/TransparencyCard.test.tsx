import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { fakeKey } from '../backend/fake-transparency';
import { expectAccessible, pending, renderApp } from '../test/helpers';

async function openCard(...args: Parameters<typeof renderApp>) {
  const app = await renderApp(...args);
  await app.user.click(screen.getByRole('button', { name: /^Sicherheit/ }));
  const heading = await screen.findByRole('heading', { name: 'Transparenzprotokoll' });
  const card = within(heading.parentElement as HTMLElement);
  await card.findByText(/^Baumgröße/);
  return { ...app, card };
}


describe('TransparencyCard', () => {
  it('shows the status, the verdict and the witnesses and is accessible', async () => {
    const { card } = await openCard();
    expect(card.getByText('Baumgröße 1042 · Bezeugt bis 1040, 1 von 1 Zeugen nötig')).toBeTruthy();
    expect(card.getByText('Das Log dieses Kontos ist genau das protokollierte.')).toBeTruthy();
    expect(card.getByText('w1.example bezeugt bis 1040')).toBeTruthy();
    expect(card.getByText('post-quantum')).toBeTruthy();
    expect(card.getByText('vor 10 Minuten')).toBeTruthy();
    expect(card.queryByRole('button', { name: 'Prüfen und bestätigen …' })).toBeNull();
    await expectAccessible();
  });

  it('shows an alarm, conflicts, staleness, a failed scan and a local copy', async () => {
    const { card } = await openCard({}, (b) => {
      b.raiseTransparencyAlarm('mismatch');
      b.transparency?.set({
        on: false,
        threshold: 0,
        witnesses: [{ name: 'w2', keys: [fakeKey('w2', false)], postQuantum: false, invalid: true, size: 0, at: null, stale: true }],
        conflicts: [
          { index: 5, seq: 2, account: 'bob', acknowledged: true },
          { index: 9, seq: 3, account: 'bob', acknowledged: false },
        ],
        pqLow: true,
        ownStale: true,
        problem: 'unavailable',
        alarm: { kind: 'mismatch', evidence: false, at: null, size: 9, other: 7, account: 'bob' },
      });
    });
    expect(card.getByText(/^Dieses Gerät liest seine eigene Kopie/)).toBeTruthy();
    expect(card.getByText('Baumgröße 1042 · Keine Zeugen eingerichtet: verglichen wird nur mit dem Baum des Servers.')).toBeTruthy();
    expect(card.getByText('Alarm „mismatch“ bei Baumgröße 9 (andere Größe 7).')).toBeTruthy();
    expect(card.getByText('Betrifft das Konto bob.')).toBeTruthy();
    expect(card.getByText('2 Konflikte, davon 1 nicht bestätigt')).toBeTruthy();
    expect(card.getByText(/^Seit über 24 Stunden hat kein Zeuge/)).toBeTruthy();
    expect(card.getByText('Letzte Prüfung fehlgeschlagen: Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    expect(card.getByText('noch keine Gegenzeichnung')).toBeTruthy();
    expect(card.getByText('veraltet')).toBeTruthy();
    expect(card.getByText('nur klassisch')).toBeTruthy();
    expect(card.getByText('Gegenzeichnung ungültig')).toBeTruthy();
    expect(card.getByText(/^Es werden weniger Post-Quanten-Zeugen/)).toBeTruthy();
    expect(card.queryByText('Zeugen festlegen')).toBeNull(); // not while the app reads its own copy
  });

  it('accepts conflicts from the card', async () => {
    const { user, card, backend } = await openCard({}, (b) => {
      b.transparency?.set({ conflicts: [{ index: 9, seq: 3, account: 'bob', acknowledged: false }] });
    });
    expect(card.getByText('1 Konflikt, davon 1 nicht bestätigt')).toBeTruthy();
    const resolve = vi.spyOn(backend, 'resolveAlert').mockResolvedValueOnce();
    await user.click(card.getByRole('button', { name: 'Prüfen und bestätigen …' }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('checkbox'));
    await user.click(within(dialog).getByRole('button', { name: 'Alarm bestätigen' }));
    expect(resolve).toHaveBeenCalledWith('transparency-conflicts', 'accept');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('accepts an alarm from the card', async () => {
    const { user, card } = await openCard({}, (b) => {
      b.raiseTransparencyAlarm('rollback');
    });
    await user.click(card.getByRole('button', { name: 'Prüfen und bestätigen …' }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('checkbox'));
    await user.click(within(dialog).getByRole('button', { name: 'Alarm bestätigen' }));
    await waitFor(() => {
      expect(card.queryByText(/^Alarm „rollback“/)).toBeNull();
    });
  });

  it('sets the witnesses and reports invalid input', async () => {
    const { user, card } = await openCard();
    await user.click(card.getByText('Zeugen festlegen'));
    const keys = card.getByRole('textbox', { name: /^Prüfschlüssel der Zeugen/ });
    const threshold = card.getByRole('spinbutton', { name: 'Nötige Gegenzeichnungen' });
    await user.type(keys, '\nzz');
    await user.click(card.getByRole('button', { name: 'Zeugen speichern' }));
    await waitFor(() => {
      expect(screen.getAllByRole('status').at(-1)?.textContent).toBe('Die Eingaben sind unvollständig oder ungültig.');
    });
    await user.clear(keys);
    await user.type(keys, `${fakeKey('w1.example')}\n  ${fakeKey('w2')}\n${fakeKey('w2', false)}\n`);
    await user.clear(threshold);
    await user.type(threshold, '2');
    await user.click(card.getByRole('button', { name: 'Zeugen speichern' }));
    expect(await card.findByText('Baumgröße 1042 · Bezeugt bis 1040, 2 von 2 Zeugen nötig')).toBeTruthy();
    expect(screen.getAllByRole('status').at(-1)?.textContent).toBe('Zeugen gespeichert');
  });

  it('takes a new generation only when the server runs it', async () => {
    const { user, card } = await openCard({}, (b) => {
      const tr = b.transparency as NonNullable<typeof b.transparency>;
      tr.set({ problem: 'tree-generation' });
      tr.serverGeneration = 3;
    });
    const input = card.getByRole('spinbutton', { name: 'Angekündigte Generation (jetzt 1)' });
    await user.type(input, '2');
    await user.click(card.getByRole('button', { name: 'Generation bestätigen' }));
    await waitFor(() => {
      expect(screen.getAllByRole('status').at(-1)?.textContent).toMatch(/^Der Server führt das Transparenzprotokoll/);
    });
    await user.clear(input);
    await user.type(input, '3');
    await user.click(card.getByRole('button', { name: 'Generation bestätigen' }));
    await waitFor(() => {
      expect(card.queryByRole('button', { name: 'Generation bestätigen' })).toBeNull();
    });
  });

  it('shows loading and error states with retry', async () => {
    const app = await renderApp({}, (b) => {
      (b.transparency as NonNullable<typeof b.transparency>).fail = 'unavailable';
    });
    await app.user.click(screen.getByRole('button', { name: /^Sicherheit/ }));
    const heading = await screen.findByRole('heading', { name: 'Transparenzprotokoll' });
    const card = within(heading.parentElement as HTMLElement);
    expect(await card.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    const transparency = app.backend.transparency as NonNullable<typeof app.backend.transparency>;
    vi.spyOn(transparency, 'getTransparency').mockReturnValueOnce(pending());
    await app.user.click(card.getByRole('button', { name: 'Erneut versuchen' }));
    expect(await card.findByText('Wird geladen …')).toBeTruthy();
  });
});
