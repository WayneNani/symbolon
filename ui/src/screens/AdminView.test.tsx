import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { FakeAdmin, sampleOrgs } from '../backend/fake-admin';
import { FakeBackend } from '../backend/fake';
import type { FakeContacts } from '../backend/fake-contacts';
import { BackendError } from '../backend/types';
import { expectAccessible, pending, renderApp, renderWithBackend } from '../test/helpers';
import { AdminView } from './AdminView';

const toast = () => screen.getAllByRole('status').at(-1)?.textContent;

async function openAdmin(...args: Parameters<typeof renderApp>) {
  const app = await renderApp(...args);
  await app.user.click(screen.getByRole('button', { name: 'Familie & Organisation' }));
  await screen.findByRole('heading', { name: 'Familie & Organisation' });
  await screen.findByRole('heading', { name: 'Regeln' });
  return app;
}

const card = (title: string) => within(screen.getByRole('heading', { name: title }).closest('section') as HTMLElement);

/** The value of a row of a settings list. */
const rowOf = (list: ReturnType<typeof card>, name: string) => list.getByText(name).parentElement?.querySelector('dd')?.textContent;

function proposalItem(text: string): HTMLElement {
  return screen.getByText(text).closest('li') as HTMLElement;
}

async function confirmIn(user: ReturnType<typeof userEvent.setup>, button: string) {
  const dialog = await screen.findByRole('dialog');
  await user.click(within(dialog).getByRole('button', { name: button }));
}

describe('AdminView', () => {
  it('checks the safety number of a member that is not verified (spec/13 AV-7a)', async () => {
    const { user, backend } = await openAdmin();
    const members = card('Mitglieder');
    const jonas = members.getByText('Jonas').closest('li')!;
    const lea = members.getByText('Lea').closest('li')!;
    expect(within(members.getByText('Mara').closest('li')!).queryByRole('button', { name: /vergleichen$/ })).toBeNull();
    await user.click(within(jonas).getByRole('button', { name: 'Sicherheitsnummer mit Jonas vergleichen' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Sicherheitsnummer mit Jonas' }));
    await user.type(dialog.getByRole('textbox'), '40597 58940 15249 82686 84321 88918 40987 75866 76579 56159 14037 04290');
    await user.click(dialog.getByRole('button', { name: 'Bestätigen' }));
    expect(await screen.findByText('Jonas ist geprüft.')).toBeTruthy();
    const contacts = backend.contacts as FakeContacts;
    contacts.fail = 'unavailable';
    await user.click(within(lea).getByRole('button', { name: 'Sicherheitsnummer mit Lea vergleichen' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
  });

  it('offers no check without contacts', async () => {
    await openAdmin({ contacts: false });
    expect(card('Mitglieder').queryByRole('button', { name: /vergleichen$/ })).toBeNull();
  });

  it('shows rules, proposals, members, applicants and access and is accessible', async () => {
    await openAdmin();
    const policy = card('Regeln');
    expect(policy.getByText(/Unterschriften von 2 der 3 Besitzer und Admins/)).toBeTruthy();
    expect(policy.getByText(/können alle ihre Tresore lesen/)).toBeTruthy();
    expect(policy.getByText('nur mit Passwort')).toBeTruthy();
    expect(rowOf(policy, 'Freigabe-Links: höchstens Tage')).toBe('7');
    expect(rowOf(policy, 'Website-Icons')).toBe('erlaubt');
    expect(rowOf(policy, 'IdP-Anmeldung: Aussteller')).toBe('keine');
    expect(policy.getByText('beliebig')).toBeTruthy();
    const proposals = card('Vorschläge');
    expect(proposals.getByText('Lea wird Admin (bisher Mitglied)')).toBeTruthy();
    expect(proposals.getByText('Richtlinie ändern: 8 Einstellungen')).toBeTruthy();
    expect(proposals.getByText('Schwellwert von 2 auf 3 setzen')).toBeTruthy();
    expect(proposals.getByText('Nicht lesbarer Vorschlag')).toBeTruthy();
    expect(proposals.getByText('Jonas (Admin) aus der Organisation entfernen')).toBeTruthy();
    expect(proposals.getByText('Tom als Admin aufnehmen')).toBeTruthy();
    expect(proposals.getByText('Änderung vom Typ set-ca, die diese Version nicht anzeigen kann')).toBeTruthy();
    expect(proposals.getByText(/1 Zustimmung ließ sich nicht prüfen/)).toBeTruthy();
    expect(proposals.getByText('Du hast zugestimmt.')).toBeTruthy();
    expect(within(proposalItem('Lea wird Admin (bisher Mitglied)')).getByText(/1 von 2 Zustimmungen · zugestimmt: Mara · läuft ab/)).toBeTruthy();
    expect(within(proposalItem('Nicht lesbarer Vorschlag')).getByText('0 von 2 Zustimmungen')).toBeTruthy();
    // Only open proposals the account has not approved can be approved; only open ones cancelled in the log.
    expect(within(proposalItem('Schwellwert von 2 auf 3 setzen')).queryByRole('button', { name: 'Zustimmen' })).toBeNull();
    expect(within(proposalItem('Schwellwert von 2 auf 3 setzen')).queryByRole('button', { name: 'Im Log abbrechen' })).toBeNull();
    expect(within(proposalItem(
      'Richtlinie ändern: 8 Einstellungen',
    )).queryByRole('button', { name: 'Zustimmen' })).toBeNull();
    const members = card('Mitglieder');
    expect(members.getByText('Mara')).toBeTruthy();
    expect(members.getByText('2 Geräte in Hardware, 1 in Software, 1 Passkeys, 8 Recovery-Codes')).toBeTruthy();
    // An emergency access is named as such and does not count as a recovery code.
    expect(
      members.getByText('1 Geräte in Hardware, 0 in Software, 2 Passkeys, 8 Recovery-Codes, Notfallzugang eingerichtet'),
    ).toBeTruthy();
    expect(members.getByText('1 Einladung ist noch nicht angenommen.')).toBeTruthy();
    expect(card('Wartet auf dich').getByText('Tom möchte beitreten')).toBeTruthy();
    const access = card('Tresore der Organisation');
    expect(access.getByText('Infrastruktur')).toBeTruthy();
    expect(access.getByText('kein Org-Mitglied mehr')).toBeTruthy();
    expect(access.getAllByText('verwalten')).toHaveLength(2);
    expect(access.getByText('schreiben')).toBeTruthy();
    await expectAccessible();
  });

  it('shows every setting a policy proposal changes, before and after, also in the confirmation (QU-4)', async () => {
    const { user, backend } = await openAdmin({}, (b) => {
      const admin = b.admin as FakeAdmin;
      const get = admin.getOrgAdmin.bind(admin);
      admin.getOrgAdmin = (id) =>
        get(id).then((v) => ({ ...v, proposals: v.proposals.map((p) => (p.id === 'p2' ? { ...p, approvedByMe: false } : p)) }));
    });
    const item = proposalItem('Richtlinie ändern: 8 Einstellungen');
    const check = (list: ReturnType<typeof card>) => {
      expect(rowOf(list, 'Freigabe-Links')).toBe('nur mit Passwort → verboten');
      expect(rowOf(list, 'Admins sehen alle Tresore')).toBe('ja → nein');
      expect(rowOf(list, 'Website-Icons')).toBe('erlaubt → verboten');
      expect(rowOf(list, 'IdP-Anmeldung: Aussteller')).toBe('keine → https://idp.example.org/');
      expect(rowOf(list, 'IdP-Anmeldung: Client-ID')).toBe('keine → symbolon');
      expect(rowOf(list, 'IdP-Anmeldung: höchstens alt (Sekunden)')).toBe('keine → 43200');
      expect(rowOf(list, 'IdP-Anmeldung: Gruppe')).toBe('keine → ""');
      expect(rowOf(list, 'require_backup (dieser Version unbekannt)')).toBe('keine → {"days":7}');
      expect(list.getByText(/^Unverändert: .*Export erlaubt: nein; /)).toBeTruthy();
    };
    check(within(item));
    await user.click(within(item).getByRole('button', { name: 'Zustimmen' }));
    check(within(await screen.findByRole('dialog')));
    await expectAccessible();
    expect(backend.admin).toBeTruthy();
  });

  it('shows whole ids, the key of a new admin and an abandoned entry, and does not approve what it cannot show', async () => {
    await openAdmin();
    const added = within(proposalItem('Tom als Admin aufnehmen'));
    expect(rowOf(added, 'Konto-ID')).toBe('a5');
    expect(rowOf(added, 'Erster Schlüssel')).toBe('5f1c');
    expect(added.getByText(/^NICHT der Schlüssel/)).toBeTruthy();
    expect(rowOf(within(proposalItem('Jonas (Admin) aus der Organisation entfernen')), 'Konto-ID')).toBe('a3');
    const fork = within(proposalItem('Abspaltung des Org-Logs auflösen: Zweig mit Eintrag 12 verwerfen'));
    expect(rowOf(fork, 'Hash des verworfenen Eintrags')).toBe('c0ffee');
    for (const text of ['Änderung vom Typ set-ca, die diese Version nicht anzeigen kann', 'Nicht lesbarer Vorschlag']) {
      const other = within(proposalItem(text));
      expect(other.getByText(/stimmt nur Änderungen zu, die es vollständig anzeigt/)).toBeTruthy();
      expect(other.queryByRole('button', { name: 'Zustimmen' })).toBeNull();
    }
  });

  it('shows a pinned key of a new admin as known, and a role it does not know by its name', async () => {
    await openAdmin({}, (b) => {
      const admin = b.admin as FakeAdmin;
      const get = admin.getOrgAdmin.bind(admin);
      admin.getOrgAdmin = (id) =>
        get(id).then((v) => ({
          ...v,
          proposals: v.proposals.map((p) =>
            p.change?.kind === 'add-member' ? { ...p, change: { ...p.change, role: 'auditor', keyState: 'pinned' } } : p,
          ),
        }));
    });
    expect(within(proposalItem('Tom als auditor aufnehmen')).getByText(/^der Schlüssel, den dieses Gerät/)).toBeTruthy();
  });

  it('approves after a confirmation: the quorum completes or one more approval counts', async () => {
    const { user } = await openAdmin();
    await user.click(within(proposalItem('Lea wird Admin (bisher Mitglied)')).getByRole('button', { name: 'Zustimmen' }));
    expect(screen.getByRole('dialog').textContent).toContain('Lea wird Admin (bisher Mitglied). Vergleiche die Änderung');
    await confirmIn(user, 'Abbrechen');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    await user.click(within(proposalItem('Lea wird Admin (bisher Mitglied)')).getByRole('button', { name: 'Zustimmen' }));
    await confirmIn(user, 'Zustimmen');
    await waitFor(() => {
      expect(toast()).toBe('Quorum erreicht, die Änderung steht im Org-Log.');
    });
    await waitFor(() => {
      expect(screen.queryByText('Lea wird Admin (bisher Mitglied)')).toBeNull();
    });
    await user.click(within(proposalItem('Tom als Admin aufnehmen')).getByRole('button', { name: 'Zustimmen' }));
    await confirmIn(user, 'Zustimmen');
    await waitFor(() => {
      expect(toast()).toBe('Zugestimmt: 1 von 2.');
    });
  });

  it('withdraws and cancels proposals', async () => {
    const { user } = await openAdmin();
    await user.click(within(proposalItem('Schwellwert von 2 auf 3 setzen')).getByRole('button', { name: 'Zurückziehen' }));
    await confirmIn(user, 'Zurückziehen');
    await waitFor(() => {
      expect(toast()).toBe('Vorschlag zurückgezogen.');
    });
    await waitFor(() => {
      expect(screen.queryByText('Schwellwert von 2 auf 3 setzen')).toBeNull();
    });
    await user.click(within(proposalItem('Änderung vom Typ set-ca, die diese Version nicht anzeigen kann')).getByRole('button', { name: 'Im Log abbrechen' }));
    expect(screen.getByRole('dialog').textContent).toContain('macht alle Zustimmungen');
    await confirmIn(user, 'Im Log abbrechen');
    await waitFor(() => {
      expect(toast()).toBe('Vorschlag abgebrochen.');
    });
  });

  it('shows a failed approval as a toast', async () => {
    const { user, backend } = await openAdmin();
    backend.admin?.setFailure('approveProposal', 'unavailable');
    await user.click(within(proposalItem('Lea wird Admin (bisher Mitglied)')).getByRole('button', { name: 'Zustimmen' }));
    await confirmIn(user, 'Zustimmen');
    await waitFor(() => {
      expect(toast()).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
  });

  it('switches orgs: an unsupported policy is shown, empty lists say so', async () => {
    const { user } = await openAdmin();
    await user.selectOptions(screen.getByRole('combobox', { name: 'Organisation' }), 'Familie');
    await screen.findByRole('alert');
    expect(screen.getByRole('alert').textContent).toContain('kennt die Richtlinie nicht (require_idp)');
    expect(screen.queryByRole('heading', { name: 'Vorschläge' })).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Wartet auf dich' })).toBeNull();
    expect(screen.getByText(/^Noch keine Gruppen/)).toBeTruthy();
    // a policy this version does not know is not changed by it (PO-4), and one admin has nothing to count
    expect(screen.queryByRole('button', { name: 'Regeln ändern' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Unterschriften ändern' })).toBeNull();
    expect(screen.getByText('Keine Tresore der Organisation, die dieses Gerät lesen kann.')).toBeTruthy();
    expect(screen.queryByText(/können alle ihre Tresore lesen/)).toBeNull();
    await expectAccessible();
  });

  it('shows errors with a retry and a loading state', async () => {
    const backend = new FakeBackend({ locked: false });
    const admin = backend.admin as FakeAdmin;
    admin.setFailure('listOrgs', 'unavailable');
    const user = userEvent.setup();
    renderWithBackend(<AdminView admin={admin} />, backend);
    await screen.findByRole('alert');
    admin.setFailure('listOrgs', null);
    admin.setFailure('getOrgAdmin', 'integrity');
    await user.click(screen.getByRole('button', { name: 'Erneut versuchen' }));
    await screen.findByText(/Die Prüfung ist fehlgeschlagen/);
    admin.setFailure('getOrgAdmin', null);
    await user.click(screen.getByRole('button', { name: 'Erneut versuchen' }));
    await screen.findByRole('heading', { name: 'Regeln' });
  });

  it('says so when the account belongs to no org, and shows loading', async () => {
    renderWithBackend(<AdminView admin={new FakeAdmin([], () => false)} />);
    await screen.findByText('Noch keine Familie oder Organisation');
    const slow = new FakeAdmin(sampleOrgs(0), () => false);
    slow.getOrgAdmin = () => pending();
    renderWithBackend(<AdminView admin={slow} />);
    await waitFor(() => {
      expect(screen.getAllByRole('status').length).toBeGreaterThan(0);
    });
  });

  it('releases a stuck org log after the question of the CLI (AN-4)', async () => {
    const { user, backend } = await openAdmin({}, (b) => {
      const admin = b.admin as FakeAdmin;
      admin.setWaiting(sampleOrgs(0)[0]?.org.id ?? '', [
        { seq: 7, type: 'set-role', account: 'Bob' },
        { seq: 8, type: 'set-policy', account: 'Bob' },
      ]);
    });
    const waiting = card('Wartet auf Verankerung');
    expect(waiting.getByText('Eintrag 7: set-role von Bob')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Einladen' })).toBeNull(); // nothing else changes a stuck log
    await expectAccessible();
    await user.click(waiting.getByRole('button', { name: 'Freigeben' }));
    const dialog = await screen.findByRole('dialog', { name: 'Bob freigeben?' });
    expect(within(dialog).getByText(/ob sie diese Änderungen selbst gemacht haben/)).toBeTruthy();
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    await user.click(waiting.getByRole('button', { name: 'Freigeben' }));
    await confirmIn(user, 'Freigeben');
    await waitFor(() => {
      expect(toast()).toBe('Bob freigegeben.');
    });
    await waitFor(() => {
      expect(screen.queryByRole('heading', { name: 'Wartet auf Verankerung' })).toBeNull();
    });
    // A release that fails (the log changed) is reported and the view loads again.
    const admin = backend.admin as FakeAdmin;
    await expect(admin.releaseOrg(sampleOrgs(0)[0]?.org.id ?? '')).rejects.toThrow();
  });

  it('reports a release that still waits or fails', async () => {
    const id = sampleOrgs(0)[0]?.org.id ?? '';
    const { user, backend } = await openAdmin({}, (b) => {
      (b.admin as FakeAdmin).setWaiting(id, [{ seq: 7, type: 'set-role', account: 'Bob' }]);
    });
    const admin = backend.admin as FakeAdmin;
    const release = admin.releaseOrg.bind(admin);
    admin.releaseOrg = (orgId) => release(orgId).then((r) => ({ ...r, stillWaiting: true }));
    await user.click(card('Wartet auf Verankerung').getByRole('button', { name: 'Freigeben' }));
    await confirmIn(user, 'Freigeben');
    await waitFor(() => {
      expect(toast()).toBe('Bob freigegeben; die Organisation wartet noch auf die Verankerung eines Besitzers oder Admins.');
    });
  });

  it('reports a release the backend refuses', async () => {
    const id = sampleOrgs(0)[0]?.org.id ?? '';
    const { user, backend } = await openAdmin({}, (b) => {
      (b.admin as FakeAdmin).setWaiting(id, [{ seq: 9, type: 'set-role', account: 'Carol' }]);
    });
    (backend.admin as FakeAdmin).setFailure('releaseOrg', 'invalid');
    await user.click(card('Wartet auf Verankerung').getByRole('button', { name: 'Freigeben' }));
    await confirmIn(user, 'Freigeben');
    await waitFor(() => {
      expect(toast()).toBe('Die Eingaben sind unvollständig oder ungültig.');
    });
  });

  it('is not offered without an admin backend', async () => {
    await renderApp({ admin: false });
    expect(screen.queryByRole('button', { name: 'Familie & Organisation' })).toBeNull();
  });
});

describe('FakeAdmin', () => {
  it('rejects unknown orgs and proposals, non-open proposals and calls while locked', async () => {
    let locked = false;
    const admin = new FakeAdmin(sampleOrgs(0), () => locked);
    await expect(admin.getOrgAdmin('nope')).rejects.toEqual(new BackendError('not-found'));
    await expect(admin.approveProposal('team', 'nope')).rejects.toEqual(new BackendError('not-found'));
    await expect(admin.approveProposal('team', 'p3')).rejects.toEqual(new BackendError('invalid'));
    await expect(admin.approveProposal('team', 'p7')).rejects.toEqual(new BackendError('not-found'));
    const again = await admin.approveProposal('team', 'p2');
    expect(again).toEqual({ appended: false, approvals: 1, threshold: 2 });
    await admin.withdrawProposal('team', 'p2', true);
    expect(admin.withdrawn).toEqual([{ proposalId: 'p2', cancel: true }]);
    expect((await admin.getOrgAdmin('team')).proposals.some((p) => p.id === 'p2')).toBe(false);
    locked = true;
    await expect(admin.listOrgs()).rejects.toEqual(new BackendError('locked'));
  });
});
