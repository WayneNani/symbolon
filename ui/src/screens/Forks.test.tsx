import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { FakeBackend } from '../backend/fake';
import type { FakeForks } from '../backend/fake-forks';
import type { ForkFact } from '../backend/forks-types';
import { sampleData } from '../backend/sample';
import type { AlertKind, SecurityAlert } from '../backend/types';
import { expectAccessible, renderApp } from '../test/helpers';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const dialog = async (name: string) => within(await screen.findByRole('dialog', { name }));
const toast = async (text: string) => {
  await waitFor(() => {
    expect(screen.getAllByRole('status').at(-1)?.textContent).toBe(text);
  });
};
const list = (d: Awaited<ReturnType<typeof dialog>>, name: string) =>
  within(d.getByRole('region', { name }))
    .getAllByRole('listitem')
    .map((l) => l.textContent);

/** Opens the notification area with one alert and presses its button. */
async function open(kind: AlertKind, partial: Partial<SecurityAlert> = {}, change: (forks: FakeForks) => void = () => undefined) {
  const data = sampleData(Date.now());
  data.security.alerts = [
    { id: kind, kind, severity: 'alarm', name: '', vault: null, detail: '', changes: [], at: null, until: null, own: null, named: null, entries: [], request: null, decision: null, ...partial },
  ];
  const app = await renderApp({ data });
  const forks = app.backend.forks as FakeForks;
  change(forks);
  await app.user.click(await nav().findByRole('button', { name: /^Meldungen/ }));
  await app.user.click(await screen.findByRole('button', { name: kind === 'server-behind' ? /^Fehlendes hochladen/ : /^Vergleichen/ }));
  return { ...app, forks };
}

describe('two versions of the account (spec/03 FR-4, FR-5)', () => {
  it('compares them and cleans up the one of the server with a recovery code', async () => {
    const app = await open('account-fork', {}, (f) => {
      const [own] = f.account.own;
      f.account.own = [...f.account.own, ...[13, 14].map((seq) => ({ ...(own as NonNullable<typeof own>), seq, type: 'add-authority' as const, kind: 'recovery' }))];
      f.account.signers.push({ id: 'tablet', name: 'Tablet (09ab6e35)', kind: 'device' });
    });
    let d = await dialog('Zwei Fassungen deines Kontos');
    expect(await d.findByText(/^Beide waren bis zum .* gleich\./)).toBeTruthy();
    expect(list(d, 'Auf diesem Gerät')).toEqual([
      '„Altes Handy (d7730b4e)“ entfernt · unterschrieben von Laptop (5c20e9f1)',
      '2× Wiederherstellungscode hinzugefügt · unterschrieben von Laptop (5c20e9f1)',
    ]);
    expect(list(d, 'Auf dem Server')).toEqual(['Gerät „Tablet (09ab6e35)“ hinzugefügt · unterschrieben von Altes Handy (d7730b4e)']);
    await expectAccessible();
    await app.user.click(d.getByRole('button', { name: 'Klären …' }));
    d = await dialog('Fassung des Servers bereinigen');
    await expectAccessible();
    const submit = d.getByRole<HTMLButtonElement>('button', { name: 'Bereinigen' });
    expect(submit.disabled).toBe(true);
    await app.user.click(d.getByRole('checkbox', { name: /^Gerät „Laptop \(5c20e9f1\)“ entfernen/ }));
    await app.user.click(d.getByRole('checkbox', { name: /^Gerät „Tablet/ }));
    await app.user.click(d.getByRole('checkbox', { name: /^Gerät „Tablet/ }));
    await app.user.type(d.getByLabelText('Wiederherstellungscode'), ' falsch ');
    app.forks.fail = 'invalid';
    await app.user.click(submit);
    expect((await d.findByRole('alert')).textContent).toBe('Der Wiederherstellungscode stimmt nicht oder ist verbraucht.');
    app.forks.fail = 'unavailable';
    await app.user.click(submit);
    await toast('Der Dienst ist gerade nicht erreichbar.');
    await app.user.click(submit);
    await toast('Dein Konto ist bereinigt.');
    expect(app.forks.calls).toEqual([['resolveAccountFork', 'falsch', ['tablet']]]);
    expect(await screen.findByText('Keine Meldungen.')).toBeTruthy();
  });

  it('follows the version that another device cleaned up, and shows it again when it changed', async () => {
    const app = await open('account-fork', {}, (f) => {
      f.account = { ...f.account, resolved: true, resolvable: false, own: [], since: null };
    });
    const d = await dialog('Zwei Fassungen deines Kontos');
    expect(await d.findByText(/Warst du das\?/)).toBeTruthy();
    expect(list(d, 'Auf diesem Gerät')).toEqual(['keine Änderung']);
    expect(d.queryByText(/^Beide waren/)).toBeNull();
    app.forks.fail = 'changed';
    app.forks.account = { ...app.forks.account, served: [] };
    await app.user.click(d.getByRole('button', { name: 'Ja, mitgehen' }));
    await waitFor(() => {
      expect(list(d, 'Auf dem Server')).toEqual(['keine Änderung']);
    });
    await app.user.click(d.getByRole('button', { name: 'Ja, mitgehen' }));
    await toast('Dieses Gerät folgt jetzt der Fassung des Servers.');
    expect(app.forks.calls).toEqual([['acceptAccountFork']]);
  });

  it('leaves the decision to another device when this one may not', async () => {
    const app = await open('account-fork', {}, (f) => {
      f.account = { ...f.account, resolvable: false };
    });
    const d = await dialog('Zwei Fassungen deines Kontos');
    expect(await d.findByText(/^Dieses Gerät kann das nicht klären\./)).toBeTruthy();
    expect(d.queryByRole('button', { name: 'Klären …' })).toBeNull();
    await app.user.click(d.getByRole('button', { name: 'Später' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(app.forks.calls).toEqual([]);
    expect(await screen.findByText('Der Server zeigt eine andere Fassung deines Kontos')).toBeTruthy();
  });

  it('says when it cannot compare, and when there is nothing to decide any more', async () => {
    const app = await open('account-fork', {}, (f) => {
      f.fail = 'no-copy';
    });
    const d = await dialog('Zwei Fassungen deines Kontos');
    expect(await d.findByText(/^Dieses Gerät kann nicht vergleichen/)).toBeTruthy();
    app.forks.fail = 'not-found';
    await app.user.click(d.getByRole('button', { name: 'Erneut versuchen' }));
    expect(await d.findByText(/^Der Server zeigt diese andere Fassung nicht mehr\./)).toBeTruthy();
  });
});

describe('two versions of a vault or an org (spec/03 FR-6…FR-8)', () => {
  it('shows what the decision means and keeps the version of the server', async () => {
    const app = await open('log-fork', { vault: 'Projekt Web' }, (f) => {
      f.log = {
        ...f.log,
        own: [...f.log.own, { seq: 10, type: 'later-type', subject: '', signers: 'dir', at: null }],
        lost: [...f.log.lost, { kind: 'only-own', name: 'Jonas', detail: '' }],
        forged: [{ seq: 9, type: '', subject: '', signers: '', at: null }],
        suspect: [{ seq: 40, account: 'Ich' }],
        incomplete: true,
      };
    });
    const d = await dialog('Zwei Fassungen von „Projekt Web“');
    await waitFor(() => {
      expect(list(d, 'Nur auf diesem Gerät')).toEqual([
        expect.stringMatching(/^Robin entfernt · unterschrieben von dir, \d/),
        'Änderung vom Typ later-type · unterschrieben von dir',
      ]);
    });
    expect(d.getByText('Stand auf diesem Gerät: 9 (3f6a1c02), auf dem Server: 9 (b81d44e7). Welchen sehen die anderen?')).toBeTruthy();
    expect(list(d, 'Auf dem Server')).toEqual([expect.stringMatching(/^Alex bekommt Zugriff · unterschrieben von Kim, \d/)]);
    expect(list(d, 'Das übernimmst du auf den Server')).toEqual(['Robin bekommt keinen Zugriff']);
    expect(list(d, 'Das gilt auf dem Server nicht')).toEqual(['Jonas hat Zugriff']);
    expect(d.getByText('3 Änderungen von Robin an Einträgen gelten dann wieder.')).toBeTruthy();
    expect(d.getByText(/^Vorsicht: 1 Änderung am Zugriff/)).toBeTruthy();
    expect(d.getByText(/^1 Änderung an Einträgen trägt einen alten Schlüssel/)).toBeTruthy();
    expect(d.getByText(/^Die Änderungen an Einträgen auf dem Server sind beschädigt/)).toBeTruthy();
    await expectAccessible();
    await app.user.click(d.getByRole('button', { name: 'Fassung des Servers behalten' }));
    await toast('Geklärt. Die anderen Mitglieder fragt ihr Gerät einmal, ob sie mitgehen.');
    expect(app.forks.calls).toEqual([['resolveLogFork', 'log-fork']]);
    expect(await screen.findByText('Keine Meldungen.')).toBeTruthy();
  });

  it('proposes it in an org that needs more approvals', async () => {
    const facts: [ForkFact, string][] = [
      [{ kind: 'role', name: 'Kim', detail: 'member' }, 'Kim behält nur: Mitglied'],
      [{ kind: 'role', name: 'Robin', detail: 'owner' }, 'Robin behält nur: Besitzer'],
      [{ kind: 'role', name: 'Alex', detail: 'admin' }, 'Alex behält nur: Admin'],
      [{ kind: 'group', name: 'Robin, Kim', detail: 'Kinder' }, 'In der Gruppe „Kinder“ bleiben nur: Robin, Kim'],
      [{ kind: 'manager', name: 'Kim', detail: 'Kinder' }, 'Die Gruppe „Kinder“ verwalten nur noch: Kim'],
      [{ kind: 'group', name: '', detail: 'Eltern' }, 'In der Gruppe „Eltern“ bleibt niemand'],
      [{ kind: 'manager', name: '', detail: 'Eltern' }, 'Die Gruppe „Eltern“ verwalten nur noch die Admins'],
      [{ kind: 'threshold', name: '', detail: '2' }, '2 Zustimmungen sind nötig'],
      [{ kind: 'policy', name: 'false', detail: 'export' }, 'Die Regel „Export erlaubt“ wird strenger: nein'],
    ];
    const app = await open('log-fork', { name: 'Familie' }, (f) => {
      f.approval = { appended: false, approvals: 1, threshold: 2 };
      f.log = {
        ...f.log,
        kind: 'org',
        served: null,
        threshold: 2,
        carried: facts.map(([fact]) => fact),
        lost: [{ kind: 'underquorum', name: 'Kim', detail: 'set-policy' }],
        readmitted: [],
      };
    });
    const d = await dialog('Zwei Fassungen von „Familie“');
    await waitFor(() => {
      expect(list(d, 'Das müssen andere Verwalter nach der Zustimmung auf dem Server wiederholen')).toEqual(facts.map(([, text]) => text));
    });
    expect(list(d, 'Auf dem Server')).toEqual(['Der Server kennt keine dieser Änderungen.']);
    expect(list(d, 'Das gilt auf dem Server nicht')).toEqual(['Auf dem Server mit zu wenigen Zustimmungen: Regeln geändert, unterschrieben von Kim']);
    await app.user.click(d.getByRole('button', { name: 'Fassung des Servers vorschlagen' }));
    await toast('Vorgeschlagen: 1 von 2 haben zugestimmt. Danach vergleichst du hier noch einmal.');
    expect(await screen.findByText('Der Server zeigt eine andere Fassung von „Familie“')).toBeTruthy();
  });

  it('follows the decision of an admin', async () => {
    const app = await open('log-fork', { vault: 'Projekt Web' }, (f) => {
      f.log = {
        ...f.log,
        resolved: true,
        resolvedBy: 'Kim',
        lost: [
          { kind: 'role', name: 'Robin', detail: '' },
          { kind: 'emergency', name: 'Kim', detail: '' },
          { kind: 'only-own', name: 'Jonas', detail: '' },
          { kind: 'group', name: 'Alex', detail: 'Kinder' },
          { kind: 'manager', name: 'Alex', detail: 'Kinder' },
          { kind: 'policy', name: '', detail: 'export' },
        ],
      };
    });
    const d = await dialog('Zwei Fassungen von „Projekt Web“');
    expect(await d.findByText(/^Geklärt von Kim\./)).toBeTruthy();
    expect(list(d, 'Diese Einschränkungen müssen weiter gelten (wird beim Mitgehen geprüft)')).toEqual([
      'Robin hat weniger Rechte',
      'Der Notfallzugriff von Kim ist beendet',
      'Alex ist nicht mehr in der Gruppe „Kinder“',
      'Alex verwaltet die Gruppe „Kinder“ nicht mehr',
      'Die Regel „Export erlaubt“ ist strenger',
    ]);
    expect(list(d, 'Das gilt auf dem Server nicht')).toEqual(['Jonas hat Zugriff']);
    expect(d.queryByRole('region', { name: 'Das übernimmst du auf den Server' })).toBeNull();
    await app.user.click(d.getByRole('button', { name: 'Mitgehen' }));
    await toast('Dieses Gerät folgt jetzt der Fassung des Servers.');
    expect(app.forks.calls).toEqual([['acceptLogFork', 'log-fork']]);
  });

  it('waits for an admin otherwise, and names the role that is left in a vault', async () => {
    const app = await open('log-fork', { vault: 'Projekt Web' }, (f) => {
      f.log = { ...f.log, resolvable: false, lost: [{ kind: 'role', name: 'Robin', detail: 'write' }, { kind: 'role', name: 'Kim', detail: 'later-role' }] };
    });
    const d = await dialog('Zwei Fassungen von „Projekt Web“');
    expect(await d.findByText(/^Klären kann das nur jemand/)).toBeTruthy();
    expect(list(d, 'Das gilt auf dem Server nicht')).toEqual(['Robin behält nur: Lesen und schreiben', 'Kim behält nur: Nur lesen']);
    expect(d.queryByRole('region', { name: 'Das übernimmst du auf den Server' })).toBeNull();
    await app.user.click(d.getByRole('button', { name: 'Später' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});

it('decides nothing while the app is locked', async () => {
  const forks = new FakeBackend().forks as FakeForks;
  await expect(forks.reupload()).rejects.toThrow('locked');
  expect(forks.calls).toEqual([]);
});

describe('a server that shows an older state (spec/28 W-B)', () => {
  it('uploads what is missing after the yes of the user', async () => {
    const app = await open('server-behind');
    let d = await dialog('Fehlendes hochladen?');
    expect(d.getByText(/^Einträge, die nach der Sicherung dazukamen/)).toBeTruthy();
    await expectAccessible();
    await app.user.click(d.getByRole('button', { name: 'Hochladen' }));
    d = await dialog('Hochgeladen');
    expect(d.getByText('8 Änderungen sind wieder auf dem Server.')).toBeTruthy();
    expect(d.getByText('Dieses Gerät und der Server sind wieder auf demselben Stand.')).toBeTruthy();
    await app.user.click(d.getByRole('button', { name: 'Schließen' }));
    expect(app.forks.calls).toEqual([['reupload']]);
    expect(await screen.findByText('Keine Meldungen.')).toBeTruthy();
  });

  it.each([
    ['integrity', /^Dem Server fehlt noch etwas/],
    ['unavailable', 'Der Dienst ist gerade nicht erreichbar.'],
  ] as const)('says what is still missing (%s)', async (problem, text) => {
    await open('server-behind', {}, (f) => {
      f.reuploaded = { uploaded: 0, failed: [{ kind: 'account', name: '', code: 'withheld' }, { kind: 'vault', name: 'Projekt Web', code: 'invalid' }], problem };
    }).then((app) => app.user.click(screen.getByRole('button', { name: 'Hochladen' })));
    const d = await dialog('Hochgeladen');
    expect(d.getByText(/^Dein Konto nicht: Der Server hat Daten zurückgehalten/)).toBeTruthy();
    expect(d.getByText('Projekt Web nicht: Die Eingaben sind unvollständig oder ungültig.')).toBeTruthy();
    expect(d.getByText(text)).toBeTruthy();
  });
});
