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
  await app.user.click(screen.getByRole('button', { name: 'Organisation' }));
  await screen.findByRole('heading', { name: 'Organisation verwalten' });
  await screen.findByRole('heading', { name: 'Quorum und Richtlinie' });
  return app;
}

const card = (title: string) => within(screen.getByRole('heading', { name: title }).parentElement as HTMLElement);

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
    expect(within(members.getByText('Mara').closest('li')!).queryByRole('button', { name: 'Prüfen' })).toBeNull();
    await user.click(within(jonas).getByRole('button', { name: 'Prüfen' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Sicherheitsnummer mit Jonas' }));
    await user.type(dialog.getByRole('textbox'), '40597 58940 15249 82686 84321 88918 40987 75866 76579 56159 14037 04290');
    await user.click(dialog.getByRole('button', { name: 'Bestätigen' }));
    expect(await screen.findByText('Jonas ist geprüft.')).toBeTruthy();
    // a member that this device does not pin, and a list that fails
    const contacts = backend.contacts as FakeContacts;
    contacts.forget('a4');
    await user.click(within(lea).getByRole('button', { name: 'Prüfen' }));
    expect(await screen.findByText('Nicht gefunden. Vielleicht wurde der Eintrag gelöscht.')).toBeTruthy();
    contacts.fail = 'unavailable';
    await user.click(within(lea).getByRole('button', { name: 'Prüfen' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
  });

  it('offers no check without contacts', async () => {
    await openAdmin({ contacts: false });
    expect(card('Mitglieder').queryByRole('button', { name: 'Prüfen' })).toBeNull();
  });

  it('shows quorum, policy, proposals, members, invitations and access and is accessible', async () => {
    await openAdmin();
    const policy = card('Quorum und Richtlinie');
    expect(policy.getByText(/brauchen 2 von 3 Owner- und Admin-Signaturen/)).toBeTruthy();
    expect(policy.getByText(/können alle ihre Tresore lesen \(admin_access\)/)).toBeTruthy();
    expect(policy.getByText('nur mit Passwort')).toBeTruthy();
    expect(policy.getByText('höchstens 7 Tage, 100 Abrufe')).toBeTruthy();
    expect(policy.getByText('beliebig')).toBeTruthy();
    const proposals = card('Vorschläge');
    expect(proposals.getByText('Lea wird Admin')).toBeTruthy();
    expect(proposals.getByText('Richtlinie setzen: Freigabe-Links verboten, Export ja, Admins sehen alle Tresore nein')).toBeTruthy();
    expect(proposals.getByText('Schwellwert auf 3 setzen')).toBeTruthy();
    expect(proposals.getByText('Nicht lesbarer Vorschlag')).toBeTruthy();
    expect(proposals.getByText('Jonas aus der Organisation entfernen')).toBeTruthy();
    expect(proposals.getByText('Tom als Admin aufnehmen')).toBeTruthy();
    expect(proposals.getByText('Änderung vom Typ set-ca')).toBeTruthy();
    expect(proposals.getByText(/1 Zustimmung ließ sich nicht prüfen/)).toBeTruthy();
    expect(proposals.getByText('Du hast zugestimmt.')).toBeTruthy();
    expect(within(proposalItem('Lea wird Admin')).getByText(/1 von 2 Zustimmungen · zugestimmt: Mara · läuft ab/)).toBeTruthy();
    expect(within(proposalItem('Nicht lesbarer Vorschlag')).getByText('0 von 2 Zustimmungen')).toBeTruthy();
    // Only open proposals the account has not approved can be approved; only open ones cancelled in the log.
    expect(within(proposalItem('Schwellwert auf 3 setzen')).queryByRole('button', { name: 'Zustimmen' })).toBeNull();
    expect(within(proposalItem('Schwellwert auf 3 setzen')).queryByRole('button', { name: 'Im Log abbrechen' })).toBeNull();
    expect(within(proposalItem(
      'Richtlinie setzen: Freigabe-Links verboten, Export ja, Admins sehen alle Tresore nein',
    )).queryByRole('button', { name: 'Zustimmen' })).toBeNull();
    const members = card('Mitglieder');
    expect(members.getByText('Mara')).toBeTruthy();
    expect(members.getByText('nur gesehen')).toBeTruthy();
    expect(members.getByText('2 Geräte in Hardware, 1 in Software, 1 Passkeys, 8 Recovery-Codes')).toBeTruthy();
    const invitations = card('Einladungen');
    expect(invitations.getByText('Tom wartet auf Aufnahme')).toBeTruthy();
    expect(invitations.getByText('offen')).toBeTruthy();
    expect(invitations.getByText('Lea aufgenommen')).toBeTruthy();
    const access = card('Zugriff auf Tresore der Organisation');
    expect(access.getByText('Infrastruktur')).toBeTruthy();
    expect(access.getByText('kein Org-Mitglied mehr')).toBeTruthy();
    expect(access.getAllByText('verwalten')).toHaveLength(2);
    expect(access.getByText('schreiben')).toBeTruthy();
    await expectAccessible();
  });

  it('approves after a confirmation: the quorum completes or one more approval counts', async () => {
    const { user } = await openAdmin();
    await user.click(within(proposalItem('Lea wird Admin')).getByRole('button', { name: 'Zustimmen' }));
    expect(screen.getByRole('dialog').textContent).toContain('Lea wird Admin. Vergleiche die Änderung');
    await confirmIn(user, 'Abbrechen');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    await user.click(within(proposalItem('Lea wird Admin')).getByRole('button', { name: 'Zustimmen' }));
    await confirmIn(user, 'Zustimmen');
    await waitFor(() => {
      expect(toast()).toBe('Quorum erreicht, die Änderung steht im Org-Log.');
    });
    await waitFor(() => {
      expect(screen.queryByText('Lea wird Admin')).toBeNull();
    });
    await user.click(within(proposalItem('Tom als Admin aufnehmen')).getByRole('button', { name: 'Zustimmen' }));
    await confirmIn(user, 'Zustimmen');
    await waitFor(() => {
      expect(toast()).toBe('Zugestimmt: 1 von 2.');
    });
  });

  it('withdraws and cancels proposals', async () => {
    const { user } = await openAdmin();
    await user.click(within(proposalItem('Schwellwert auf 3 setzen')).getByRole('button', { name: 'Zurückziehen' }));
    await confirmIn(user, 'Zurückziehen');
    await waitFor(() => {
      expect(toast()).toBe('Vorschlag zurückgezogen.');
    });
    await waitFor(() => {
      expect(screen.queryByText('Schwellwert auf 3 setzen')).toBeNull();
    });
    await user.click(within(proposalItem('Änderung vom Typ set-ca')).getByRole('button', { name: 'Im Log abbrechen' }));
    expect(screen.getByRole('dialog').textContent).toContain('macht alle Zustimmungen');
    await confirmIn(user, 'Im Log abbrechen');
    await waitFor(() => {
      expect(toast()).toBe('Vorschlag abgebrochen.');
    });
  });

  it('shows a failed approval as a toast', async () => {
    const { user, backend } = await openAdmin();
    backend.admin?.setFailure('approveProposal', 'unavailable');
    await user.click(within(proposalItem('Lea wird Admin')).getByRole('button', { name: 'Zustimmen' }));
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
    expect(screen.getByText('Keine offenen Vorschläge.')).toBeTruthy();
    expect(screen.getByText('Keine Einladungen.')).toBeTruthy();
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
    await screen.findByRole('heading', { name: 'Quorum und Richtlinie' });
  });

  it('says so when the account administers no org, and shows loading', async () => {
    renderWithBackend(<AdminView admin={new FakeAdmin([], () => false)} />);
    await screen.findByText('Du verwaltest keine Organisation.');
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
    expect(card('Vorschläge').getByText(/keine/i)).toBeTruthy();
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
      expect(toast()).toBe('Bob freigegeben; die Organisation wartet noch auf die Verankerung eines Owners oder Admins.');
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
    expect(screen.queryByRole('button', { name: 'Organisation' })).toBeNull();
  });
});

describe('FakeAdmin', () => {
  it('rejects unknown orgs and proposals, non-open proposals and calls while locked', async () => {
    let locked = false;
    const admin = new FakeAdmin(sampleOrgs(0), () => locked);
    await expect(admin.getOrgAdmin('nope')).rejects.toEqual(new BackendError('not-found'));
    await expect(admin.approveProposal('team', 'nope')).rejects.toEqual(new BackendError('not-found'));
    await expect(admin.approveProposal('team', 'p3')).rejects.toEqual(new BackendError('invalid'));
    const again = await admin.approveProposal('team', 'p2');
    expect(again).toEqual({ appended: false, approvals: 1, threshold: 2 });
    await admin.withdrawProposal('team', 'p2', true);
    expect(admin.withdrawn).toEqual([{ proposalId: 'p2', cancel: true }]);
    expect((await admin.getOrgAdmin('team')).proposals.some((p) => p.id === 'p2')).toBe(false);
    locked = true;
    await expect(admin.listOrgs()).rejects.toEqual(new BackendError('locked'));
  });
});
