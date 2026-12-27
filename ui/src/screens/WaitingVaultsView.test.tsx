import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { WaitingVault } from '../backend/consent-types';
import { FakeBackend } from '../backend/fake';
import type { FakeConsent } from '../backend/fake-consent';
import { sampleWaiting } from '../backend/fake-consent';
import { expectAccessible, renderApp, renderWithBackend } from '../test/helpers';
import { WaitingVaultsSection, WaitingVaultsView } from './WaitingVaultsView';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const view = () => within(screen.getByRole('region', { name: 'Wartende Tresore' }));
const [unknown] = sampleWaiting() as [WaitingVault];
const TITLE = 'Von einem unbekannten Konto (b81e6f02…)';

const other = (partial: Partial<WaitingVault>): WaitingVault => ({ ...unknown, ownerName: '', ...partial });

async function openView(options: Parameters<typeof renderApp>[0] = { consent: true }) {
  const app = await renderApp(options);
  await app.user.click(await nav().findByRole('button', { name: /^Wartende Tresore/ }));
  await screen.findByRole('heading', { name: 'Wartende Tresore', level: 2 });
  return { ...app, consent: app.backend.consent as FakeConsent };
}

describe('WaitingVaultsView', () => {
  it('accepts an owner with a name after showing the safety number', async () => {
    const { user, consent } = await openView();
    expect(nav().getByRole('button', { name: 'Wartende Tresore 1 Tresor wartet auf deine Entscheidung' })).toBeTruthy();
    expect(await view().findByRole('heading', { name: TITLE })).toBeTruthy();
    expect(view().queryByText(/Wird geladen …|Kein Tresor wartet/)).toBeNull();
    expect(view().getByText(/nur lesen/)).toBeTruthy();
    await expectAccessible();
    await user.click(view().getByRole('button', { name: `${TITLE} annehmen` }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Besitzer dieses Tresors annehmen?' }));
    expect(dialog.getByRole('group', { name: 'Eure Sicherheitsnummer' }).textContent).toBe(unknown.safetyNumber.replace(/ /g, ''));
    await expectAccessible();
    const confirm = dialog.getByRole('button', { name: 'Annehmen' });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    const name = dialog.getByRole('textbox', { name: /^Name für diesen Kontakt/ });
    await user.type(name, 'zwei Wörter');
    await user.click(confirm);
    expect((await dialog.findByRole('alert')).textContent).toMatch(/^Dieser Name geht nicht/);
    await user.clear(name);
    expect(dialog.queryByRole('alert')).toBeNull();
    await user.type(name, 'mara');
    await user.click(confirm);
    expect(await screen.findByText('Angenommen: Die Tresore dieses Kontos sind jetzt da.')).toBeTruthy();
    expect(consent.accepted).toEqual([{ vaultId: unknown.id, name: 'mara' }]);
    expect(await view().findByText('Kein Tresor wartet.')).toBeTruthy();
    expect(view().queryByRole('list')).toBeNull();
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('shows a changed key and reports a failure without accepting', async () => {
    const { user, consent } = await openView();
    await user.click(await view().findByRole('button', { name: `${TITLE} annehmen` }));
    const dialog = within(await screen.findByRole('dialog'));
    await user.type(dialog.getByRole('textbox'), 'mara');
    consent.fail = 'key-changed';
    consent.vaults = [{ ...unknown, safetyNumber: '11111 22222' }];
    await user.click(dialog.getByRole('button', { name: 'Annehmen' }));
    expect((await dialog.findByRole('alert')).textContent).toMatch(/einen anderen Schlüssel/);
    await waitFor(() => {
      expect(dialog.getByRole('group', { name: 'Eure Sicherheitsnummer' }).textContent).toBe('1111122222');
    });
    consent.fail = 'unavailable';
    await user.click(dialog.getByRole('button', { name: 'Annehmen' }));
    await waitFor(() => {
      expect(screen.getAllByRole('status').at(-1)?.textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
    await user.click(dialog.getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(consent.accepted).toEqual([]);
  });

  it('asks for no name when the owner is a contact already', async () => {
    const { user, consent } = await openView({ consent: [other({ id: 'k', ownerId: 'c0', ownerName: 'Mara', role: 'admin' })] });
    await user.click(await view().findByRole('button', { name: 'Von Mara annehmen' }));
    const accept = within(await screen.findByRole('dialog'));
    expect(accept.queryByRole('textbox')).toBeNull();
    await user.click(accept.getByRole('button', { name: 'Annehmen' }));
    await waitFor(() => {
      expect(consent.accepted).toEqual([{ vaultId: 'k', name: '' }]);
    });
  });

  it('explains org vaults and vaults that cannot be checked, and pages on', async () => {
    const { user, consent } = await openView({
      consent: [
        other({ id: '1111111122', kind: 'org', ownerId: '9999999900', role: '', safetyNumber: '' }),
        other({ id: '2222222233', kind: 'problem', ownerId: '', role: '', safetyNumber: '', problem: 'withheld' }),
        ...Array.from({ length: 20 }, (_, i) => other({ id: `v${String(i)}`, ownerId: `o${String(i)}` })),
      ],
    });
    expect(nav().getByRole('button', { name: 'Wartende Tresore mindestens 20 Tresore warten auf deine Entscheidung' })).toBeTruthy();
    expect(await view().findByText(/^Das behauptet nur der Server/)).toBeTruthy();
    const rows = view().getAllByRole('listitem').map((li) => li.textContent);
    expect(rows[0]).toMatch(/^Von einer Organisation \(99999999…\), der dieses Gerät nicht beigetreten istTresor 11111111…Das behauptet/);
    expect(rows[1]).toMatch(/^Tresor 22222222… lässt sich nicht prüfenDer Server hat Daten zurückgehalten/);
    expect(rows[2]).toBe('Von einem unbekannten Konto (o0…)Tresor v0… · nur lesenAnnehmen …');
    expect(view().getByText(/^Der Server hat Daten zurückgehalten/)).toBeTruthy();
    expect(view().getAllByRole('listitem')).toHaveLength(20);
    expect(view().getAllByRole('button', { name: /annehmen$/ })).toHaveLength(18);
    await user.click(view().getByRole('button', { name: 'Weitere anzeigen' }));
    await waitFor(() => {
      expect(view().getAllByRole('listitem')).toHaveLength(22);
    });
    expect(view().queryByRole('button', { name: 'Weitere anzeigen' })).toBeNull();
    consent.vaults = [];
  });

  it('is not offered without waiting vaults or without the backend', async () => {
    await renderApp();
    expect(nav().queryByRole('button', { name: /^Wartende Tresore/ })).toBeNull();
    const none = new FakeBackend({ locked: false, consent: false });
    const { container } = renderWithBackend(<WaitingVaultsSection onChanged={() => undefined} />, none);
    expect(container.querySelector('section')).toBeNull();
  });

  it('shows an error with a retry', async () => {
    const backend = new FakeBackend({ locked: false, consent: true });
    const consent = backend.consent as FakeConsent;
    consent.fail = 'unavailable';
    renderWithBackend(<WaitingVaultsView consent={consent} onChanged={() => undefined} />, backend);
    expect(screen.getByText('Wird geladen …')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(await screen.findByRole('alert')).toBeTruthy();
    screen.getByRole('button', { name: 'Erneut versuchen' }).click();
    expect(await screen.findByRole('heading', { name: TITLE })).toBeTruthy();
  });
});
