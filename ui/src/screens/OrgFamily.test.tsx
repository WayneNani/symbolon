import { screen, waitFor, within } from '@testing-library/react';
import type userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { APPLICANT_NUMBER, type FakeAdmin } from '../backend/fake-admin';
import type { FakeBackend } from '../backend/fake';
import { expectAccessible, renderApp } from '../test/helpers';

type User = ReturnType<typeof userEvent.setup>;

const toast = async (text: string) => {
  await waitFor(() => {
    expect(screen.getAllByRole('status').at(-1)?.textContent).toBe(text);
  });
};

/** Opens the page at an org of the samples; most changes count at once in one with threshold 1. */
async function open(org: string, prepare: (admin: FakeAdmin) => void = () => undefined) {
  const app = await renderApp({}, (b: FakeBackend) => {
    prepare(b.admin as FakeAdmin);
  });
  await app.user.click(screen.getByRole('button', { name: 'Familie & Organisation' }));
  await app.user.selectOptions(await screen.findByRole('combobox', { name: 'Organisation' }), org);
  await screen.findByRole('heading', { name: 'Regeln' });
  return { ...app, admin: app.backend.admin as FakeAdmin };
}

/** One signature is enough in the team. */
const single = (admin: FakeAdmin) => {
  admin.edit('team').policy.threshold = 1;
};

const press = (user: User, name: string | RegExp) => user.click(screen.getByRole('button', { name }));
const dialog = async (name: string | RegExp) => within(await screen.findByRole('dialog', { name }));
const row = (name: string) => within(screen.getByText(name, { selector: 'b' }).closest('li') as HTMLElement);

describe('founding and joining', () => {
  it('founds an org and invites', async () => {
    const { user, admin } = await open('Familie');
    await press(user, 'Neu gründen');
    let d = await dialog('Neu gründen');
    expect(d.getByRole<HTMLButtonElement>('button', { name: 'Gründen' }).disabled).toBe(true);
    await user.type(d.getByRole('textbox', { name: 'Name' }), 'Familie');
    await user.click(d.getByRole('button', { name: 'Gründen' }));
    expect((await d.findByRole('alert')).textContent).toContain('Diesen Namen gibt es hier schon');
    await user.type(d.getByRole('textbox', { name: 'Name' }), ' Neu');
    expect(d.queryByRole('alert')).toBeNull();
    await expectAccessible();
    await user.click(d.getByRole('button', { name: 'Gründen' }));
    await toast('„Familie Neu“ ist gegründet. Lade jetzt die anderen ein.');
    expect(await screen.findByText(/Du bist Besitzer · 1 Mitglied$/)).toBeTruthy();
    await press(user, 'Einladen');
    d = await dialog('Jemanden einladen');
    const code = d.getByLabelText('Einladungscode').textContent;
    expect(code).toMatch(/^symbolon-org:/);
    await expectAccessible();
    await user.click(d.getByRole('button', { name: 'Kopieren' }));
    await toast('Einladungscode kopiert. Die Zwischenablage wird nach 30 s geleert.');
    expect(admin.calls).toContainEqual(['copyInvitation', code]);
    admin.setFailure('copyInvitation', 'unavailable');
    await user.click(d.getByRole('button', { name: 'Kopieren' }));
    await toast('Der Dienst ist gerade nicht erreichbar.');
    await user.click(d.getByRole('button', { name: 'Fertig' }));
    expect(await screen.findByText('1 Einladung ist noch nicht angenommen.')).toBeTruthy();
    admin.setFailure('invite', 'unavailable');
    await press(user, 'Einladen');
    await toast('Der Dienst ist gerade nicht erreichbar.');
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('accepts an invitation, then compares the number of the owner and waits for the admission', async () => {
    const { user, admin } = await open('Familie');
    await press(user, 'Einladung annehmen');
    const d = await dialog('Einladung annehmen');
    const submit = () => user.click(d.getByRole('button', { name: 'Annehmen' }));
    await user.type(d.getByRole('textbox', { name: 'Einladungscode' }), 'falsch');
    await user.type(d.getByRole('textbox', { name: /^Name/ }), 'Familie');
    await submit();
    expect((await d.findByRole('alert')).textContent).toContain('Dieser Code gilt nicht');
    await user.clear(d.getByRole('textbox', { name: 'Einladungscode' }));
    await user.type(d.getByRole('textbox', { name: 'Einladungscode' }), ' symbolon-org:ab ');
    await submit();
    expect((await d.findByRole('alert')).textContent).toContain('Diesen Namen gibt es hier schon');
    await user.type(d.getByRole('textbox', { name: /^Name/ }), ' Muster');
    admin.setFailure('joinOrg', 'unavailable');
    await submit();
    await toast('Der Dienst ist gerade nicht erreichbar.');
    expect(d.queryByRole('alert')).toBeNull();
    admin.setFailure('joinOrg', null);
    await submit();
    const number = await dialog('Sicherheitsnummer mit Mara');
    expect(number.getByText('11111')).toBeTruthy();
    await user.keyboard('{Escape}');
    expect(await screen.findByRole('heading', { name: 'Familie Muster: noch nicht aufgenommen' })).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'Regeln' })).toBeNull();
    await expectAccessible();
  });
});

describe('admitting', () => {
  it('admits only with the number the applicant reads out', async () => {
    const { user, admin } = await open('Team Infrastruktur', (a) => {
      a.applicant = { ...a.applicant, accountId: 'a5', name: 'a5' }; // no contact yet: shown by the account id
    });
    await press(user, 'Tom: Prüfen und aufnehmen');
    const d = await dialog('a5 aufnehmen');
    expect(d.queryByText(/11111/)).toBeNull(); // the number is heard, not copied
    const submit = () => user.click(d.getByRole('button', { name: 'Vergleichen und aufnehmen' }));
    await user.type(d.getByRole('textbox', { name: 'Nummer, die dir vorgelesen wird' }), '1 2');
    expect(d.getByRole<HTMLButtonElement>('button', { name: 'Vergleichen und aufnehmen' }).disabled).toBe(true);
    await user.type(d.getByRole('textbox', { name: 'Name für deine Kontakte' }), 'Tom');
    await submit();
    expect((await d.findByRole('alert')).textContent).toContain('Die Nummer stimmt nicht');
    admin.setFailure('admit', 'name-taken');
    await user.clear(d.getByRole('textbox', { name: /^Nummer/ }));
    await user.type(d.getByRole('textbox', { name: /^Nummer/ }), APPLICANT_NUMBER);
    await submit();
    expect((await d.findByRole('alert')).textContent).toContain('schon vergeben');
    admin.setFailure('admit', 'unavailable');
    await submit();
    await toast('Der Dienst ist gerade nicht erreichbar.');
    admin.setFailure('admit', null);
    await expectAccessible();
    await submit();
    await toast('Tom gehört jetzt zu „Team Infrastruktur“.');
    await waitFor(() => {
      expect(screen.queryByRole('heading', { name: 'Wartet auf dich' })).toBeNull();
    });
    expect(row('Tom').getByText('geprüft')).toBeTruthy();
  });

  it('asks no number of a verified contact, and reports an account that cannot be met', async () => {
    const { user, admin } = await open('Team Infrastruktur', (a) => {
      a.applicant = { ...a.applicant, pin: 'verified' };
      a.setFailure('meetApplicant', 'key-changed');
    });
    await press(user, 'Tom: Prüfen und aufnehmen');
    await waitFor(() => {
      expect(screen.getAllByRole('status').at(-1)?.textContent).toContain('einen anderen Schlüssel');
    });
    admin.setFailure('meetApplicant', null);
    await press(user, 'Tom: Prüfen und aufnehmen');
    const d = await dialog('Tom aufnehmen');
    expect(d.queryByRole('textbox')).toBeNull();
    await user.click(d.getByRole('button', { name: 'Später' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    await press(user, 'Tom: Prüfen und aufnehmen');
    await user.click((await dialog('Tom aufnehmen')).getByRole('button', { name: 'Aufnehmen' }));
    await toast('Tom gehört jetzt zu „Team Infrastruktur“.');
  });

  it('asks the name of somebody who was compared, but has none', async () => {
    const { user } = await open('Team Infrastruktur', (a) => {
      a.applicant = { ...a.applicant, name: 'a5', pin: 'verified' };
    });
    await press(user, 'Tom: Prüfen und aufnehmen');
    const d = await dialog('a5 aufnehmen');
    expect(d.getByRole<HTMLButtonElement>('button', { name: 'Aufnehmen' }).disabled).toBe(true);
    await user.type(d.getByRole('textbox', { name: 'Name für deine Kontakte' }), 'Oma Erna');
    await user.click(d.getByRole('button', { name: 'Aufnehmen' }));
    await toast('Oma Erna gehört jetzt zu „Team Infrastruktur“.');
  });
});

describe('members', () => {
  it('changes a role after a question, at once or as a proposal', async () => {
    const { user, admin } = await open('Team Infrastruktur');
    const role = () => screen.getByRole<HTMLSelectElement>('combobox', { name: 'Rolle von Lea' });
    await user.selectOptions(role(), 'Admin');
    let d = await dialog('Lea: Rolle „Admin“ geben?');
    expect(d.getByText(/^Bisher: Mitglied\. Lea darf dann/)).toBeTruthy();
    await user.click(d.getByRole('button', { name: 'Abbrechen' }));
    expect(role().value).toBe('member');
    expect(admin.calls).toEqual([]);
    await user.selectOptions(role(), 'Admin');
    d = await dialog('Lea: Rolle „Admin“ geben?');
    await user.click(d.getByRole('button', { name: 'Rolle geben' }));
    await toast('Vorgeschlagen: 1 von 2 Unterschriften. Die anderen sehen es bei sich unter „Vorschläge“.');
    single(admin);
    await user.selectOptions(role(), 'Besitzer');
    await user.click((await dialog('Lea: Rolle „Besitzer“ geben?')).getByRole('button', { name: 'Rolle geben' }));
    await toast('Lea hat jetzt die Rolle „Besitzer“.');
    await waitFor(() => {
      expect(role().value).toBe('owner');
    });
    admin.setFailure('setRole', 'too-few-admins');
    await user.selectOptions(screen.getByRole('combobox', { name: 'Rolle von Mara' }), 'Mitglied');
    await user.click((await dialog('Mara: Rolle „Mitglied“ geben?')).getByRole('button', { name: 'Rolle geben' }));
    await toast('So blieben zu wenige Besitzer und Admins übrig, um später noch etwas zu ändern. Es wurde nichts geändert.');
  });

  it('offboards a member and names what is left to do', async () => {
    const { user, admin } = await open('Team Infrastruktur', (a) => {
      single(a);
      a.preview.changes = [{ seq: 4, account: 'Lea' }];
      a.preview.vaults.push({ name: 'Archiv', kept: false, admins: ['Ich'], error: 'contested' });
    });
    await press(user, 'Lea: Entfernen …');
    const d = await dialog('Lea entfernen?');
    expect(await d.findByText('Zugriff wird entzogen')).toBeTruthy();
    expect(d.getByText('offen, entziehen kann nur: Mara')).toBeTruthy();
    expect(d.getByText('Änderung 4 von Lea')).toBeTruthy();
    await expectAccessible();
    await user.click(d.getByRole('button', { name: 'Entfernen' }));
    let left = await dialog('Lea ist ausgeschieden');
    expect(left.getByText('Zugriff entzogen, Schlüssel erneuert')).toBeTruthy();
    expect(left.getByText(/^nicht gelungen\. /)).toBeTruthy();
    expect(left.getByText('Router')).toBeTruthy();
    expect(screen.queryByText('Lea', { selector: 'b' })).toBeNull();
    await expectAccessible();
    admin.setFailure('offboard', 'unavailable');
    await user.click(left.getByRole('button', { name: 'Erneut versuchen' }));
    await toast('Der Dienst ist gerade nicht erreichbar.');
    admin.setFailure('offboard', null);
    admin.preview.vaults = [{ name: 'Archiv', kept: true, admins: ['Mara'], error: null }];
    await user.click(left.getByRole('button', { name: 'Erneut versuchen' }));
    await waitFor(() => {
      expect(left.queryByRole('button', { name: 'Erneut versuchen' })).toBeNull();
    });
    left = await dialog('Lea ist ausgeschieden');
    expect(left.queryByText(/^Es gibt keinen Eintrag/)).toBeNull(); // Lea can still read what Mara has to take back
    await user.click(left.getByRole('button', { name: 'Fertig' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(admin.calls.map((c) => c[0])).toEqual(['offboard', 'offboard']);
  });

  it('goes on with somebody who left', async () => {
    const { user, admin } = await open('Team Infrastruktur', (a) => {
      single(a);
      a.edit('team').left = [{ accountId: 'a9', name: 'Nina' }];
      a.preview.vaults = [{ name: 'Archiv', kept: true, admins: [], error: null }];
    });
    await press(user, 'Nina: Was ist noch zu tun?');
    const d = await dialog('Nina ist ausgeschieden');
    expect(await d.findByText(/^offen, und sonst verwaltet niemand diesen Tresor/)).toBeTruthy();
    expect(d.queryByRole('radio')).toBeNull();
    await expectAccessible();
    admin.preview.vaults = [];
    await user.click(d.getByRole('button', { name: 'Weiter' }));
    const left = await dialog('Nina ist ausgeschieden');
    expect(await left.findByText(/^Es gibt keinen Eintrag, den Nina/)).toBeTruthy();
    expect(admin.calls).toEqual([['offboard', 'team', 'a9']]);
  });

  it('says that an offboarding waits for more signatures, and names an error it does not know', async () => {
    const { user } = await open('Team Infrastruktur', (a) => {
      a.preview.vaults = [{ name: 'Archiv', kept: false, admins: [], error: 'from-the-future' }];
    });
    await press(user, 'Mara: Entfernen …');
    await user.click((await dialog('Mara entfernen?')).getByRole('button', { name: 'Entfernen' }));
    const left = await dialog('Mara scheidet aus');
    expect(left.getByText(/1 von 2 Unterschriften/)).toBeTruthy();
    expect(left.getByText(/^nicht gelungen\. /)).toBeTruthy();
  });

  it('removes a member from the org alone, also when the preview fails', async () => {
    const { user, admin } = await open('Team Infrastruktur', (a) => {
      single(a);
      a.setFailure('previewOffboard', 'unavailable');
    });
    await press(user, 'Lea: Entfernen …');
    const d = await dialog('Lea entfernen?');
    expect(await d.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    expect(d.getByRole<HTMLButtonElement>('button', { name: 'Entfernen' }).disabled).toBe(true);
    await user.click(d.getByRole('radio', { name: 'Nur aus der Organisation' }));
    await user.click(d.getByRole('radio', { name: 'Ganz ausscheiden (empfohlen)' }));
    await user.click(d.getByRole('radio', { name: 'Nur aus der Organisation' }));
    await user.click(d.getByRole('button', { name: 'Entfernen' }));
    await toast('Lea gehört nicht mehr zu „Team Infrastruktur“.');
    expect(admin.calls).toEqual([['removeMember', 'team', 'a4']]);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('says that a member holds no vault', async () => {
    const { user } = await open('Team Infrastruktur', (a) => {
      a.preview.vaults = [];
    });
    await press(user, 'Lea: Entfernen …');
    expect(await (await dialog('Lea entfernen?')).findByText(/^Lea hat keinen Zugriff auf Tresore/)).toBeTruthy();
  });
});

describe('groups', () => {
  it('creates and changes a group', async () => {
    const { user, admin } = await open('Team Infrastruktur');
    await press(user, 'Neue Gruppe');
    let d = await dialog('Neue Gruppe');
    await user.type(d.getByRole('textbox', { name: 'Name' }), 'Betrieb');
    const members = within(d.getByRole('group', { name: 'Wer gehört dazu?' }));
    await user.click(members.getByRole('checkbox', { name: 'Mara' }));
    await user.click(members.getByRole('checkbox', { name: 'Lea' }));
    await user.click(members.getByRole('checkbox', { name: 'Mara' }));
    // Owners and admins may change a group anyway.
    const managers = within(d.getByRole('group', { name: /^Wer darf das ändern/ }));
    expect(managers.getAllByRole('checkbox')).toHaveLength(1);
    await user.click(managers.getByRole('checkbox', { name: 'Lea' }));
    await expectAccessible();
    await user.click(d.getByRole('button', { name: 'Speichern' }));
    expect((await d.findByRole('alert')).textContent).toContain('schon vergeben');
    await user.type(d.getByRole('textbox', { name: 'Name' }), ' 2');
    admin.setFailure('setGroup', 'unavailable');
    await user.click(d.getByRole('button', { name: 'Speichern' }));
    await toast('Der Dienst ist gerade nicht erreichbar.');
    admin.setFailure('setGroup', null);
    await user.click(d.getByRole('button', { name: 'Speichern' }));
    await toast('Gruppe „Betrieb 2“ gespeichert.');
    await screen.findByText('Betrieb 2');
    expect(admin.edit('team').groups.at(-1)).toMatchObject({ members: ['a4'], managers: ['a4'] });

    await press(user, 'Gruppe Probezeit: Bearbeiten');
    d = await dialog('Gruppe Probezeit: Bearbeiten');
    expect(d.queryByRole('textbox')).toBeNull(); // the name is local and stays
    await user.click(within(d.getByRole('group', { name: 'Wer gehört dazu?' })).getByRole('checkbox', { name: 'Jonas' }));
    await user.click(d.getByRole('button', { name: 'Speichern' }));
    await toast('Gruppe „Probezeit“ gespeichert.');
    expect(admin.edit('team').groups[1]?.members).toEqual(['a3']);
  });

  it('asks the name of a group that another admin made', async () => {
    const { user, admin } = await open('Team Infrastruktur', (a) => {
      a.edit('team').groups = [{ groupId: 'c0ffee00aa', name: 'c0ffee00', members: ['a2'], managers: [] }];
    });
    await press(user, 'Gruppe c0ffee00: Bearbeiten');
    const d = await dialog('Gruppe c0ffee00: Bearbeiten');
    expect(d.getByRole<HTMLButtonElement>('button', { name: 'Speichern' }).disabled).toBe(true);
    await user.type(d.getByRole('textbox', { name: 'Name' }), 'Kinder');
    await user.click(d.getByRole('button', { name: 'Speichern' }));
    await toast('Gruppe „Kinder“ gespeichert.');
    expect(admin.edit('team').groups[0]?.name).toBe('Kinder');
  });

  it('asks nothing about managers where everybody may change groups', async () => {
    const { user } = await open('Familie');
    await press(user, 'Neue Gruppe');
    expect((await dialog('Neue Gruppe')).queryByRole('group', { name: /^Wer darf das ändern/ })).toBeNull();
  });

  it('shows a plain member the page without actions, but the groups that member manages', async () => {
    const { user } = await open('Sportverein');
    expect(screen.getByText(/Du bist Mitglied · 3 Mitglieder/)).toBeTruthy();
    for (const name of ['Einladen', 'Regeln ändern', 'Neue Gruppe', 'Mit Verzeichnis abgleichen', 'Lea: Entfernen …', 'Gruppe Jugend: Bearbeiten']) {
      expect(screen.queryByRole('button', { name })).toBeNull();
    }
    expect(screen.queryByRole('combobox', { name: 'Rolle von Lea' })).toBeNull();
    await expectAccessible();
    await press(user, 'Gruppe Vorstand: Bearbeiten');
    const d = await dialog('Gruppe Vorstand: Bearbeiten');
    expect(d.queryByRole('group', { name: /^Wer darf das ändern/ })).toBeNull();
  });
});

describe('rules', () => {
  it('shows what changes before it signs', async () => {
    const { user, admin } = await open('Team Infrastruktur', (a) => {
      single(a);
      const setting = a.edit('team').policy.settings.find((s) => s.key === 'admin_access');
      Object.assign(setting ?? {}, { old: 'false', new: 'false' });
    });
    await press(user, 'Regeln ändern');
    let d = await dialog('Regeln ändern');
    expect(d.getByRole<HTMLButtonElement>('button', { name: 'Weiter' }).disabled).toBe(true);
    await user.selectOptions(d.getByRole('combobox', { name: 'Admins sehen alle Tresore' }), 'ja');
    await user.clear(d.getByRole('spinbutton', { name: 'Freigabe-Links: höchstens Tage' }));
    await user.type(d.getByRole('spinbutton', { name: 'Freigabe-Links: höchstens Tage' }), '14');
    await expectAccessible();
    admin.setFailure('previewPolicy', 'invalid');
    await user.click(d.getByRole('button', { name: 'Weiter' }));
    expect((await d.findByRole('alert')).textContent).toContain('Ein Wert geht so nicht');
    admin.setFailure('previewPolicy', 'unavailable');
    await user.click(d.getByRole('button', { name: 'Weiter' }));
    await toast('Der Dienst ist gerade nicht erreichbar.');
    admin.setFailure('previewPolicy', null);
    await user.click(d.getByRole('button', { name: 'Weiter' }));
    d = await dialog('Das ändert sich');
    expect(d.getByText('7 → 14')).toBeTruthy();
    expect(d.getByText('nein → ja')).toBeTruthy();
    expect(d.getByText(/können alle ihre Tresore lesen/)).toBeTruthy();
    await user.click(d.getByRole('button', { name: 'Zurück' }));
    d = await dialog('Regeln ändern');
    expect(d.getByRole<HTMLInputElement>('spinbutton', { name: 'Freigabe-Links: höchstens Tage' }).value).toBe('14');
    await user.click(d.getByRole('button', { name: 'Weiter' }));
    await user.click((await dialog('Das ändert sich')).getByRole('button', { name: 'Unterschreiben' }));
    await toast('Die neuen Regeln gelten.');
    expect(admin.calls).toContainEqual(['previewPolicy', 'team', { admin_access: 'true', share_link_max_days: '14' }]);
  });

  it('sets and drops the login at an identity provider as one value, and resets the login of a member', async () => {
    const { user, admin } = await open('Team Infrastruktur', single);
    const edit = async () => {
      await press(user, 'Regeln ändern');
      return dialog('Regeln ändern');
    };
    const field = (d: Awaited<ReturnType<typeof edit>>, name: string) => d.getByLabelText(`IdP-Anmeldung: ${name}`);
    const sign = async (d: Awaited<ReturnType<typeof edit>>) => {
      await user.click(d.getByRole('button', { name: 'Weiter' }));
      await user.click((await dialog('Das ändert sich')).getByRole('button', { name: 'Unterschreiben' }));
      await toast('Die neuen Regeln gelten.');
    };
    let d = await edit();
    await user.click(d.getByText('Anmeldung beim Identitätsanbieter'));
    await user.type(field(d, 'Aussteller'), 'https://idp.example.org/');
    await user.type(field(d, 'Client-ID'), 'symbolon');
    await sign(d);
    expect(admin.calls).toContainEqual(['previewPolicy', 'team', { idp: 'https://idp.example.org/,symbolon,43200,' }]);

    await user.click(await screen.findByRole('button', { name: 'Lea: Anmeldung zurücksetzen' }));
    const question = await dialog('Anmeldung von Lea zurücksetzen?');
    await user.click(question.getByRole('button', { name: 'Anmeldung zurücksetzen' }));
    await toast('Zurückgesetzt. Lea meldet sich jetzt neu an.');
    expect(admin.calls).toContainEqual(['resetIdP', 'team', 'a4']);

    d = await edit();
    await user.clear(field(d, 'höchstens alt (Sekunden)'));
    await user.type(field(d, 'höchstens alt (Sekunden)'), '7200');
    await user.type(field(d, 'Gruppe'), 'team');
    await sign(d);
    expect(admin.calls).toContainEqual(['previewPolicy', 'team', { idp: 'https://idp.example.org/,symbolon,7200,team' }]);

    d = await edit();
    await user.clear(field(d, 'Aussteller'));
    await sign(d);
    expect(admin.calls).toContainEqual(['previewPolicy', 'team', { idp: 'none' }]);
  });

  it('changes the number of signatures and warns at both ends', async () => {
    const { user, admin } = await open('Team Infrastruktur');
    await press(user, 'Unterschriften ändern');
    const d = await dialog('Unterschriften ändern');
    expect(d.getByText(/Bisher: 2\.$/)).toBeTruthy();
    const choice = d.getByRole('combobox', { name: 'Nötige Unterschriften' });
    expect(d.getByRole<HTMLButtonElement>('button', { name: 'Unterschreiben' }).disabled).toBe(true);
    await user.selectOptions(choice, '1 von 3');
    expect(d.getByText(/kann jeder Besitzer oder Admin das allein/)).toBeTruthy();
    await user.selectOptions(choice, '3 von 3');
    expect(d.getByText(/^Fällt einer aus/)).toBeTruthy();
    await expectAccessible();
    single(admin);
    await user.click(d.getByRole('button', { name: 'Unterschreiben' }));
    await toast('Ab jetzt nötige Unterschriften: 3.');
    expect(await screen.findByText(/Unterschriften von 3 der 3/)).toBeTruthy();
  });

  it('gives the admins the vaults when the rules say so', async () => {
    const { user, admin } = await open('Team Infrastruktur');
    await press(user, 'Admins Zugriff geben');
    await toast('Zugriff gegeben: Jonas (Infrastruktur).');
    await press(user, 'Admins Zugriff geben');
    await toast('Alle Besitzer und Admins haben schon Zugriff.');
    admin.setFailure('grantVaultAdmins', 'unavailable');
    await press(user, 'Admins Zugriff geben');
    await toast('Der Dienst ist gerade nicht erreichbar.');
  });
});

describe('directory', () => {
  it('compares with a list and offers the step for each difference', async () => {
    const { user, admin } = await open('Team Infrastruktur');
    await press(user, 'Mit Verzeichnis abgleichen');
    const d = await dialog('Mit Verzeichnis abgleichen');
    await user.type(d.getByRole('textbox', { name: 'Benutzernamen' }), 'nora{Enter}paul');
    await expectAccessible();
    admin.setFailure('compareDirectory', 'invalid');
    await user.click(d.getByRole('button', { name: 'Vergleichen' }));
    expect((await d.findByRole('alert')).textContent).toContain('Ein Name je Zeile');
    admin.setFailure('compareDirectory', null);
    await user.click(d.getByRole('button', { name: 'Vergleichen' }));
    await screen.findByRole('heading', { name: 'Abgleich mit dem Verzeichnis' });
    expect(admin.calls).toContainEqual(['compareDirectory', 'team', { names: 'nora\npaul', url: '', group: '', token: '' }]);
    expect(screen.getByText('nora: hat hier noch kein Konto')).toBeTruthy();
    await expectAccessible();
    await press(user, 'paul: Einladen');
    await user.click((await dialog('Jemanden einladen')).getByRole('button', { name: 'Fertig' }));
    await press(user, 'tom: Prüfen und aufnehmen');
    const admit = await dialog('Tom aufnehmen');
    await user.type(admit.getByRole('textbox', { name: /^Nummer/ }), APPLICANT_NUMBER);
    await user.click(admit.getByRole('button', { name: 'Vergleichen und aufnehmen' }));
    await waitFor(() => {
      expect(screen.queryByText('tom: wartet auf Aufnahme')).toBeNull(); // done, so no suggestion any more
    });
    await user.click(within(screen.getByRole('heading', { name: 'Abgleich mit dem Verzeichnis' }).closest('section') as HTMLElement).getByRole('button', { name: 'Lea: Entfernen …' }));
    await user.click((await dialog('Lea entfernen?')).getByRole('button', { name: 'Abbrechen' }));
    await press(user, 'Schließen');
    expect(screen.queryByRole('heading', { name: 'Abgleich mit dem Verzeichnis' })).toBeNull();
  });

  it('asks a SCIM service, and says when nothing differs', async () => {
    const { user, admin } = await open('Team Infrastruktur');
    await press(user, 'Mit Verzeichnis abgleichen');
    const d = await dialog('Mit Verzeichnis abgleichen');
    await user.click(d.getByRole('radio', { name: 'SCIM-Dienst fragen' }));
    await user.click(d.getByRole('radio', { name: 'Liste einfügen' }));
    await user.click(d.getByRole('radio', { name: 'SCIM-Dienst fragen' }));
    await user.type(d.getByRole('textbox', { name: /^Adresse/ }), 'https://scim.example.org');
    await user.type(d.getByRole('textbox', { name: 'Gruppe' }), 'team');
    const token = d.getByLabelText<HTMLInputElement>(/^Zugangstoken/);
    expect(token.type).toBe('password');
    await user.type(token, 'geheim');
    admin.setFailure('compareDirectory', 'not-found');
    await user.click(d.getByRole('button', { name: 'Vergleichen' }));
    expect((await d.findByRole('alert')).textContent).toBe('Diese Gruppe gibt es im Verzeichnis nicht.');
    admin.setFailure('compareDirectory', 'unavailable');
    await user.click(d.getByRole('button', { name: 'Vergleichen' }));
    await toast('Der Dienst ist gerade nicht erreichbar.');
    admin.compareDirectory = (_org, source) => {
      expect(source).toEqual({ names: '', url: 'https://scim.example.org', group: 'team', token: 'geheim' });
      return Promise.resolve([]);
    };
    await user.click(d.getByRole('button', { name: 'Vergleichen' }));
    expect(await screen.findByText('Die Mitglieder stimmen mit dem Verzeichnis überein.')).toBeTruthy();
  });
});
