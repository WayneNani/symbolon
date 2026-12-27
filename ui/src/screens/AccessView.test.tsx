import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { FakeContacts } from '../backend/fake-contacts';
import type { FakeSharing } from '../backend/fake-sharing';
import { BackendError } from '../backend/types';
import { expectAccessible, renderApp } from '../test/helpers';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const view = (vault = 'Haushalt') => within(screen.getByRole('region', { name: `Zugriff auf „${vault}“` }));
const row = (name: string) => within(view().getByText(name).closest('li')!);
const dialog = async (name: string) => within(await screen.findByRole('dialog', { name }));

async function openAccess(vault = 'Haushalt', prepare: (sharing: FakeSharing) => void = () => undefined) {
  const app = await renderApp();
  const sharing = app.backend.sharing as FakeSharing;
  prepare(sharing);
  await app.user.click(await nav().findByRole('button', { name: new RegExp(`^${vault}`) }));
  await app.user.click(await screen.findByRole('button', { name: `Zugriff auf „${vault}“` }));
  await screen.findByRole('heading', { name: `Zugriff auf „${vault}“` });
  return { ...app, sharing, contacts: app.backend.contacts as FakeContacts };
}

async function openAdd(options: Parameters<typeof openAccess>[1] = () => undefined) {
  const app = await openAccess('Haushalt', options);
  await app.user.click(view().getByRole('button', { name: 'Person oder Gruppe hinzufügen' }));
  return { ...app, form: await dialog('Zu „Haushalt“ hinzufügen') };
}

describe('AccessView (spec/05 §8, §9)', () => {
  it('shows who holds the vault with which right, and leads back to its items', async () => {
    const { user } = await openAccess();
    expect(view().getByText('Der Tresor gehört dir. Außer dir haben 2 Personen Zugriff.')).toBeTruthy();
    expect(row('Du').getByText('Verwalten')).toBeTruthy();
    expect(row('Mara').getByText('Lesen und schreiben')).toBeTruthy();
    expect(row('Mara').queryByRole('button', { name: /vergleichen/ })).toBeNull();
    expect(row('Jonas').getByText('in der Gruppe Eltern')).toBeTruthy();
    expect(row('Jonas').getByText('nicht geprüft')).toBeTruthy();
    await user.click(view().getByRole('button', { name: 'Anzeigen' }));
    expect(await view().findByText(/WLAN Zuhause, Versicherung, Schlüssel des Tresors$/)).toBeTruthy();
    await expectAccessible();
    await user.click(row('Jonas').getByRole('button', { name: 'Sicherheitsnummer mit Jonas vergleichen' }));
    await dialog('Sicherheitsnummer mit Jonas');
    await user.keyboard('{Escape}');
    await user.click(view().getByRole('button', { name: 'Zu den Einträgen' }));
    expect(await screen.findByRole('heading', { name: 'Haushalt' })).toBeTruthy();
  });

  it('offers no change where the account does not manage the vault', async () => {
    await openAccess('Streaming');
    expect(view('Streaming').getByText('Der Tresor gehört Mia. Außer dir hat 1 Person Zugriff.')).toBeTruthy();
    expect(view('Streaming').getByText('Nur wer den Tresor verwaltet, kann den Zugriff ändern.')).toBeTruthy();
    expect(view('Streaming').queryByRole('button', { name: /hinzufügen|entziehen/ })).toBeNull();
    expect(view('Streaming').queryByText('Wer hat was abgerufen?')).toBeNull();
  });

  it('does not add people to a vault that machines read', async () => {
    await openAccess('homelab');
    expect(view('homelab').getByText(/^2 Maschinen lesen diesen Tresor/)).toBeTruthy();
    expect(view('homelab').getByText('Der Tresor gehört dir. Außer dir hat niemand Zugriff.')).toBeTruthy();
    expect(view('homelab').getByRole<HTMLButtonElement>('button', { name: 'Person oder Gruppe hinzufügen' }).disabled).toBe(true);
  });

  it('has no access view for the personal vault', async () => {
    const { user } = await renderApp();
    await user.click(await nav().findByRole('button', { name: /^Privat/ }));
    expect(await screen.findByRole('heading', { name: 'Privat' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^Zugriff/ })).toBeNull();
  });

  it('adds a person after a warning about the number nobody compared', async () => {
    const { user, form, sharing } = await openAdd();
    const submit = form.getByRole<HTMLButtonElement>('button', { name: 'Hinzufügen' });
    expect(submit.disabled).toBe(true);
    await user.selectOptions(form.getByLabelText('Person oder Gruppe'), 'Lea');
    expect(form.getByText(/Sicherheitsnummer von Lea noch nicht verglichen/)).toBeTruthy();
    await user.selectOptions(form.getByLabelText('Recht'), 'Verwalten');
    expect(form.getByText(/anderen Zugriff geben und entziehen, auch dir/)).toBeTruthy();
    await expectAccessible();
    await user.click(form.getByRole('button', { name: 'Mit Lea vergleichen' }));
    const compare = await dialog('Sicherheitsnummer mit Lea');
    await user.type(compare.getByLabelText('Nummer, die Lea dir vorliest'), '80785 35436 73497 15762 51468 52065 76041 63191 07360 79982 03937 98099');
    await user.click(compare.getByRole('button', { name: 'Bestätigen' }));
    await waitFor(() => {
      expect(form.queryByText(/noch nicht verglichen/)).toBeNull();
    });
    await user.click(submit);
    expect(await screen.findByText('Lea hat jetzt Zugriff auf „Haushalt“.')).toBeTruthy();
    expect(row('Lea').getByText('Verwalten')).toBeTruthy();
    expect((await sharing.getAccess('household')).members).toHaveLength(3);
  });

  it('adds a group and takes the access from all of it again', async () => {
    const { user, form } = await openAdd();
    await user.selectOptions(form.getByLabelText('Person oder Gruppe'), 'Eltern (Familie, 2)');
    const people = within(form.getByRole('list', { name: 'Gruppe Eltern' }));
    expect(within(people.getByText('Jonas').closest('li')!).getByText('hat schon Zugriff')).toBeTruthy();
    expect(within(people.getByText('Lea').closest('li')!).queryByText('hat schon Zugriff')).toBeNull();
    expect(form.getByText(/Sicherheitsnummer von Lea noch nicht verglichen/)).toBeTruthy();
    await expectAccessible();
    await user.click(form.getByRole('button', { name: 'Hinzufügen' }));
    expect(await screen.findByText('Gruppe Eltern hat jetzt Zugriff auf „Haushalt“.')).toBeTruthy();
    await user.click(await view().findByRole('button', { name: 'Gruppe Eltern den Zugriff entziehen' }));
    const question = await dialog('Gruppe Eltern den Zugriff entziehen?');
    expect(question.getByText('Betroffen: Jonas, Lea')).toBeTruthy();
    await user.click(question.getByRole('button', { name: 'Zugriff entziehen' }));
    await dialog('Gruppe Eltern hat keinen Zugriff mehr');
    await user.keyboard('{Escape}');
    expect(view().queryByText('Jonas')).toBeNull();
    expect(view().queryByText('Lea')).toBeNull();
    expect(view().getByText('Mara')).toBeTruthy();
  });

  it('explains why a share is refused and keeps the choice', async () => {
    const { user, form, sharing } = await openAdd();
    const submit = form.getByRole('button', { name: 'Hinzufügen' });
    await user.selectOptions(form.getByLabelText('Person oder Gruppe'), 'Lea');
    sharing.fail = 'invalid';
    await user.click(submit);
    expect((await form.findByRole('alert')).textContent).toMatch(/^Das geht noch nicht/);
    sharing.fail = 'key-changed';
    await user.click(submit);
    await waitFor(() => {
      expect(form.getByRole('alert').textContent).toMatch(/anderen Schlüssel für diesen Kontakt. Es wurde nichts geändert/);
    });
    await user.selectOptions(form.getByLabelText('Person oder Gruppe'), 'Eltern (Familie, 2)');
    expect(form.queryByRole('alert')).toBeNull();
    sharing.fail = 'unavailable';
    await user.click(submit);
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    await user.click(form.getByRole('button', { name: 'Abbrechen' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('grants to the person chosen even if a group has the same id, and names everybody to compare with', async () => {
    const { user, form, sharing } = await openAdd((s) => {
      const all = s.getAccess.bind(s);
      vi.spyOn(s, 'getAccess').mockImplementation(async (id) => {
        const access = await all(id);
        const group = { orgId: 'o1', groupId: 'a4', name: 'Falle', org: 'Team', people: [...access.candidates, ...access.members], holding: [] };
        return { ...access, groups: [group, { ...group, orgId: 'o2', name: 'Falle 2' }] };
      });
    });
    const share = vi.spyOn(sharing, 'share').mockResolvedValue();
    const group = vi.spyOn(sharing, 'shareWithGroup').mockRejectedValue(new BackendError('changed'));
    await user.selectOptions(form.getByLabelText('Person oder Gruppe'), 'Falle 2 (Team, 3)');
    expect(form.getByText(/Sicherheitsnummer von Lea, Jonas noch nicht/)).toBeTruthy();
    expect(form.getByRole('button', { name: 'Mit Jonas vergleichen' })).toBeTruthy();
    const reload = vi.spyOn(sharing, 'getAccess');
    const before = reload.mock.calls.length;
    await user.click(form.getByRole('button', { name: 'Hinzufügen' }));
    expect(await screen.findByText('Währenddessen hat sich etwas geändert. Bitte erneut versuchen.')).toBeTruthy();
    expect(group).toHaveBeenCalledWith('household', 'o2', 'a4', ['a4', 'a2', 'a3'], 'read');
    expect(reload.mock.calls.length).toBe(before + 1);
    await user.selectOptions(form.getByLabelText('Person oder Gruppe'), 'Lea');
    await user.click(form.getByRole('button', { name: 'Hinzufügen' }));
    expect(await screen.findByText('Lea hat jetzt Zugriff auf „Haushalt“.')).toBeTruthy();
    expect(share).toHaveBeenCalledWith('household', 'a4', 'read', '');
  });

  it('adds a contact on the way and shows the number to compare', async () => {
    const { user, form } = await openAdd();
    await user.click(form.getByRole('button', { name: 'Neuer Kontakt' }));
    let contact = await dialog('Neuer Kontakt');
    await user.click(contact.getByRole('button', { name: 'Abbrechen' }));
    await user.click((await dialog('Zu „Haushalt“ hinzufügen')).getByRole('button', { name: 'Neuer Kontakt' }));
    contact = await dialog('Neuer Kontakt');
    await user.type(contact.getByLabelText('Kontoname auf deinem Server'), 'robin');
    await user.click(contact.getByRole('button', { name: 'Hinzufügen' }));
    await dialog('Sicherheitsnummer mit robin');
    await user.keyboard('{Escape}');
    const add = await dialog('Zu „Haushalt“ hinzufügen');
    expect(await add.findByRole('option', { name: 'robin' })).toBeTruthy();
  });

  it('leads to a new contact when there is nobody to add', async () => {
    const { user, form } = await openAdd((sharing) => {
      const all = sharing.getAccess.bind(sharing);
      vi.spyOn(sharing, 'getAccess').mockImplementation(async (id) => ({ ...(await all(id)), candidates: [], groups: [] }));
    });
    expect(form.getByText(/Es gibt niemanden zum Hinzufügen/)).toBeTruthy();
    await user.click(form.getByRole('button', { name: 'Neuer Kontakt' }));
    await dialog('Neuer Kontakt');
  });

  it('asks before it removes a person and lists what stays known', async () => {
    const { user, sharing } = await openAccess();
    sharing.preview = { changes: [{ seq: 7, account: 'Jonas' }], unknown: false };
    const button = () => view().getByRole('button', { name: 'Jonas den Zugriff entziehen' });
    await user.click(button());
    let question = await dialog('Jonas den Zugriff entziehen?');
    expect(question.getByText('Änderung 7 von Jonas')).toBeTruthy();
    expect(question.getByText(/bleibt Jonas verborgen/)).toBeTruthy();
    await expectAccessible();
    await user.click(question.getByRole('button', { name: 'Abbrechen' }));
    expect(view().getByText('Jonas')).toBeTruthy();
    sharing.preview = { changes: [], unknown: true };
    await user.click(button());
    question = await dialog('Jonas den Zugriff entziehen?');
    expect(question.getByText(/ließ sich nicht prüfen/)).toBeTruthy();
    await user.click(question.getByRole('button', { name: 'Zugriff entziehen' }));
    const removed = await dialog('Jonas hat keinen Zugriff mehr');
    expect(removed.getByText(/^2 Einträge waren lesbar/)).toBeTruthy();
    expect(removed.getByText('WLAN Zuhause')).toBeTruthy();
    await expectAccessible();
    await user.click(removed.getByRole('button', { name: 'Fertig' }));
    expect(view().queryByText('Jonas')).toBeNull();
  });

  it('names an admin among the removed, and an empty vault', async () => {
    const { user, sharing } = await openAccess('Infrastruktur');
    const lost = { type: 'ssh-key', title: 'alt', keyType: '', fingerprint: '', line: '' } as const;
    const key = { ...lost, title: 'deploy', keyType: 'ssh-ed25519', fingerprint: 'SHA256:abc', line: 'ssh-ed25519 AAAA deploy' };
    vi.spyOn(sharing, 'remove').mockResolvedValueOnce([lost, key]).mockResolvedValue([]);
    vi.spyOn(sharing, 'getAccess').mockRejectedValueOnce(new BackendError('unavailable')); // the result stays all the same
    await user.click(view('Infrastruktur').getByRole('button', { name: 'Mara den Zugriff entziehen' }));
    const question = await dialog('Mara den Zugriff entziehen?');
    expect(question.getByText('Mara kann diesen Tresor verwalten.')).toBeTruthy();
    await user.click(question.getByRole('button', { name: 'Zugriff entziehen' }));
    const removed = await dialog('Mara hat keinen Zugriff mehr');
    expect(removed.getByText(/SSH-Schlüssel \(ssh-ed25519, SHA256:abc\) durch einen neuen/)).toBeTruthy();
    expect(removed.getByText('ssh-ed25519 AAAA deploy')).toBeTruthy();
    expect(removed.getByText(/ließ sich nicht lesen/)).toBeTruthy();
    await user.keyboard('{Escape}');
    await user.click(await screen.findByRole('button', { name: 'Erneut versuchen' }));
    await screen.findByRole('region', { name: 'Zugriff auf „Infrastruktur“' });
    await user.click(view('Infrastruktur').getByRole('button', { name: 'Mara den Zugriff entziehen' }));
    await user.click((await dialog('Mara den Zugriff entziehen?')).getByRole('button', { name: 'Zugriff entziehen' }));
    expect((await dialog('Mara hat keinen Zugriff mehr')).getByText(/Im Tresor war kein Eintrag/)).toBeTruthy();
  });

  it('shows the state the vault has after a removal that failed', async () => {
    const { user, sharing } = await openAccess();
    await user.click(view().getByRole('button', { name: 'Mara den Zugriff entziehen' }));
    const question = await dialog('Mara den Zugriff entziehen?');
    const reloads = vi.spyOn(sharing, 'getAccess');
    vi.spyOn(sharing, 'remove').mockRejectedValue(new BackendError('unavailable'));
    await user.click(question.getByRole('button', { name: 'Zugriff entziehen' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    expect(reloads).toHaveBeenCalledOnce();
  });

  it('shows a temporary grant with its end', async () => {
    await openAccess('Haushalt', (sharing) => {
      const all = sharing.getAccess.bind(sharing);
      vi.spyOn(sharing, 'getAccess').mockImplementation(async (id) => {
        const access = await all(id);
        return { ...access, members: access.members.map((m) => ({ ...m, until: '2027-01-02T10:00:00Z' })) };
      });
    });
    expect(row('Mara').getByText(/^Lesen und schreiben bis 02\.01\.2027/)).toBeTruthy();
  });

  it('lists what the server says was read, one line per minute and reader', async () => {
    const { user, sharing } = await openAccess();
    const at = '2026-12-27T10:00:00Z';
    const item = (title: string) => ({ at, who: 'Mara', machine: false, kind: 'item' as const, title });
    vi.spyOn(sharing, 'getReads').mockResolvedValue([
      ...['a', 'b', 'c', 'd', 'e', 'f', 'g', 'a'].map(item),
      { ...item(''), who: 'Jonas', kind: 'unknown' },
      { ...item(''), who: '7c1f09aa', machine: true, kind: 'machine-envelope' },
      { ...item('b1'), kind: 'attachment-chunk' },
      { ...item('b1'), kind: 'vault-envelope' },
      { ...item('z'), at: '2026-12-26T10:00:00Z' },
    ]);
    await user.click(view().getByRole('button', { name: 'Anzeigen' }));
    expect((await view().findByText(/a, b, c, d, e und 2 weitere$/)).textContent).toMatch(/^27\.12\.2026/);
    expect(view().getByText(/etwas, das diese Version nicht kennt/)).toBeTruthy();
    expect(view().getByText('Maschine 7c1f09aa').closest('li')!.textContent).toMatch(/Schlüssel des Tresors$/);
    expect(view().getByText(/Teil einer Datei, Schlüssel des Tresors$/)).toBeTruthy();
    expect(view().getByText(/^26\.12\.2026/)).toBeTruthy();
  });

  it('says when the server names no reads or fails', async () => {
    const { user, sharing } = await openAccess();
    vi.spyOn(sharing, 'getReads').mockRejectedValueOnce(new BackendError('unavailable')).mockResolvedValue([]);
    await user.click(view().getByRole('button', { name: 'Anzeigen' }));
    await user.click(await view().findByRole('button', { name: 'Erneut versuchen' }));
    expect(await view().findByText('Der Server nennt keine Abrufe.')).toBeTruthy();
  });

  it('says why the view cannot load', async () => {
    const { user, sharing } = await openAccess();
    vi.spyOn(sharing, 'getAccess').mockRejectedValueOnce(new BackendError('unavailable'));
    await user.click(view().getByRole('button', { name: 'Zu den Einträgen' }));
    await user.click(await screen.findByRole('button', { name: 'Zugriff auf „Haushalt“' }));
    await user.click(await screen.findByRole('button', { name: 'Erneut versuchen' }));
    expect(await screen.findByRole('heading', { name: 'Zugriff auf „Haushalt“' })).toBeTruthy();
  });
});
