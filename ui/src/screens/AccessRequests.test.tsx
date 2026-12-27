import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { FakeSharing } from '../backend/fake-sharing';
import { sampleData } from '../backend/sample';
import type { SecurityAlert } from '../backend/types';
import { endTime, NO_END, type End } from '../components/accessfields';
import { expectAccessible, renderApp } from '../test/helpers';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const dialog = async (name: string) => within(await screen.findByRole('dialog', { name }));
const press = (app: { user: { click: (e: Element) => Promise<void> } }, name: string | RegExp) =>
  app.user.click(screen.getByRole('button', { name }));
const toast = async (text: string) => {
  await waitFor(() => {
    expect(screen.getAllByRole('status').at(-1)?.textContent).toBe(text);
  });
};

const HOUR = 3_600_000;
const inHours = (h: number) => new Date(Date.now() + h * HOUR).toISOString();

function alert(partial: Partial<SecurityAlert> & Pick<SecurityAlert, 'id' | 'kind'>): SecurityAlert {
  return { severity: 'info', name: 'Jonas', vault: 'Infrastruktur', detail: '', changes: [], at: null, until: null, own: null, named: null, entries: [], request: null, decision: null, ...partial };
}

const asked = (partial: Partial<NonNullable<SecurityAlert['request']>> = {}) =>
  ({ vaultId: 'infra', requestId: 'r1', hash: 'h1', accountId: 'a3', role: 'write', until: null, unmatched: false, ...partial }) as const;

async function openAlerts(...alerts: SecurityAlert[]) {
  const data = sampleData(Date.now());
  data.security.alerts = alerts;
  const app = await renderApp({ data });
  await app.user.click(await nav().findByRole('button', { name: /^Meldungen/ }));
  await screen.findByRole('heading', { name: 'Meldungen', level: 2 });
  return { ...app, sharing: app.backend.sharing as FakeSharing };
}

async function openAccess(vault: string) {
  const app = await renderApp();
  await app.user.click(await nav().findByRole('button', { name: new RegExp(`^${vault}`) }));
  await app.user.click(await screen.findByRole('button', { name: `Zugriff auf „${vault}“` }));
  await screen.findByRole('heading', { name: `Zugriff auf „${vault}“` });
  return { ...app, sharing: app.backend.sharing as FakeSharing };
}

describe('the end of an access (spec/15 TG-1)', () => {
  const now = Date.parse('2027-01-01T12:00:00Z');
  const end = (kind: End['kind'], date = '') => endTime({ kind, date }, '2027-01-03T00:00:00Z', now);
  it('is none, the one asked for, some days ahead or a time within a year', () => {
    expect(end('none')).toBe('');
    expect(end('asked')).toBe('2027-01-03T00:00:00Z');
    expect(end('7')).toBe('2027-01-08T12:00:00.000Z');
    expect(end('date', '2027-01-01T12:00:01Z')).toBe('2027-01-01T12:00:01.000Z');
    expect(end('date', '2028-01-01T12:00:00Z')).toBe('2028-01-01T12:00:00.000Z');
    expect(end('date', '2028-01-01T12:00:01Z')).toBeNull();
    expect(end('date', '2027-01-01T12:00:00Z')).toBeNull();
    expect(end('date')).toBeNull();
    expect(endTime(NO_END, null, now)).toBe('');
  });
});

describe('answering requests for access (spec/15 AR-4)', () => {
  it('shows what was asked for, and gives less', async () => {
    const until = inHours(48);
    const app = await openAlerts(alert({ id: 'q', kind: 'access-request', detail: 'Umzug', request: asked({ until }) }));
    const grant = vi.spyOn(app.sharing, 'grantRequest');
    expect(screen.getByText(/^Lesen und schreiben, bis .*\. Grund: „Umzug“$/)).toBeTruthy();
    expect(screen.queryByText('Verschwindet, sobald die Ursache behoben ist.')).toBeNull();
    await expectAccessible();
    await press(app, /^Zulassen …/);
    let form = await dialog('Jonas zulassen?');
    expect(form.getByLabelText<HTMLSelectElement>('Zugriff gilt').value).toBe('asked');
    await app.user.selectOptions(form.getByLabelText('Recht'), 'Nur lesen');
    await expectAccessible();
    app.sharing.fail = 'changed';
    await app.user.click(form.getByRole('button', { name: 'Zulassen' }));
    expect((await form.findByRole('alert')).textContent).toMatch(/^Diese Anfrage gibt es so nicht mehr/);
    const reads = vi.spyOn(app.backend, 'getAlerts');
    await app.user.click(form.getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(reads).toHaveBeenCalled(); // the request may be gone
    });
    await press(app, /^Zulassen …/);
    form = await dialog('Jonas zulassen?');
    await app.user.selectOptions(form.getByLabelText('Recht'), 'Nur lesen');
    await app.user.click(form.getByRole('button', { name: 'Zulassen' }));
    await toast('Jonas hat jetzt Zugriff auf „Infrastruktur“.');
    expect(grant).toHaveBeenLastCalledWith('infra', 'r1', 'h1', 'read', until);
    expect(await screen.findByText('Keine Meldungen.')).toBeTruthy();
    expect((await app.sharing.getAccess('infra')).members.find((m) => m.accountId === 'a3')).toMatchObject({ role: 'read', until });

    // The backend does not take another request than the one shown.
    await expect(app.sharing.grantRequest('infra', 'r1', 'h2', 'read', '')).rejects.toMatchObject({ code: 'changed' });
    form = within(document.body);
    expect(form.queryByRole('dialog')).toBeNull();
  });

  it('asks before a refusal, and says when it failed', async () => {
    const app = await openAlerts(alert({ id: 'q', kind: 'access-request', request: asked() }));
    expect(screen.getByText('Lesen und schreiben, unbefristet. Ohne Angabe eines Grundes.')).toBeTruthy();
    await press(app, /^Zulassen …/);
    let form = await dialog('Jonas zulassen?');
    expect(form.getByLabelText<HTMLSelectElement>('Zugriff gilt').value).toBe('none');
    app.sharing.fail = 'unavailable';
    await app.user.click(form.getByRole('button', { name: 'Zulassen' }));
    await toast('Der Dienst ist gerade nicht erreichbar.');
    await app.user.click(form.getByRole('button', { name: 'Abbrechen' }));
    for (const fail of ['unavailable', null] as const) {
      app.sharing.fail = fail;
      await press(app, /^Ablehnen/);
      form = await dialog('Anfrage von Jonas ablehnen?');
      await app.user.click(form.getByRole('button', { name: 'Ablehnen' }));
      await toast(fail === null ? 'Die Anfrage von Jonas ist abgelehnt.' : 'Der Dienst ist gerade nicht erreichbar.');
    }
    expect(await screen.findByText('Keine Meldungen.')).toBeTruthy();
  });

  it('lets somebody in at once in an emergency, or objects', async () => {
    const emergency = (id: string, accountId: string, name: string) =>
      alert({ id, kind: 'breakglass-request', severity: 'alarm', name, detail: 'Server steht', until: inHours(1.5), request: asked({ requestId: id, accountId, role: 'read', until: inHours(4) }) });
    const app = await openAlerts(emergency('e1', 'a3', 'Jonas'), emergency('e2', 'a4', 'Lea'));
    expect(screen.getAllByText(/^Widerspricht niemand, kommt der Zugriff in 1 Stunde, sobald danach das Gerät eines Verwalters synchronisiert\.$/)).toHaveLength(2);
    await press(app, /^Sofort zulassen … .*Lea/);
    await app.user.click((await dialog('Lea zulassen?')).getByRole('button', { name: 'Zulassen' }));
    await toast('Lea hat jetzt Zugriff auf „Infrastruktur“.');
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: /Lea/ })).toBeNull();
    });
    await press(app, /^Widersprechen … ?.*Jonas|^Widersprechen .*Jonas/);
    await app.user.click((await dialog('Jonas widersprechen?')).getByRole('button', { name: 'Widersprechen' }));
    await toast('Jonas kommt nicht hinein.');
    expect(await screen.findByText('Keine Meldungen.')).toBeTruthy();
  });

  it('says what somebody could read who was in already', async () => {
    const app = await openAlerts(alert({ id: 'e', kind: 'breakglass-request', severity: 'alarm', until: inHours(1), request: asked() }));
    await app.sharing.share('infra', 'a3', 'read', inHours(4)); // by another admin in the meantime
    await press(app, /^Widersprechen/);
    await app.user.click((await dialog('Jonas widersprechen?')).getByRole('button', { name: 'Widersprechen' }));
    const gone = await dialog('Jonas hat keinen Zugriff mehr');
    expect(gone.getAllByRole('listitem').length).toBeGreaterThan(0);
    await app.user.click(gone.getByRole('button', { name: 'Fertig' }));
    expect(await screen.findByText('Keine Meldungen.')).toBeTruthy();
  });

  it('shows an emergency request that no setup fits, and does not offer an end that is past', async () => {
    const app = await openAlerts(
      alert({ id: 'e', kind: 'breakglass-request', severity: 'alarm', name: 'Lea', request: asked({ requestId: 'e', accountId: 'a4', unmatched: true }) }),
      alert({ id: 'q', kind: 'access-request', at: inHours(-1), request: asked({ until: inHours(-0.5) }) }),
    );
    expect(screen.getByText(/^Dafür ist kein Notfallzugriff eingerichtet, .* Lea kommt so nicht hinein\./)).toBeTruthy();
    expect(screen.getByText('Lesen und schreiben. Ohne Angabe eines Grundes.')).toBeTruthy();
    expect(screen.getByText('vor 1 Stunde, laut Server')).toBeTruthy();
    expect(screen.queryByRole('button', { name: /(Widersprechen|ulassen).*Lea/ })).toBeNull();
    await press(app, /^Zulassen … .*Jonas/);
    const form = await dialog('Jonas zulassen?');
    expect(form.getByLabelText<HTMLSelectElement>('Zugriff gilt').value).toBe('1');
    await app.user.click(form.getByRole('button', { name: 'Abbrechen' }));
    await press(app, /^Ablehnen.*Lea/);
    await app.user.click((await dialog('Anfrage von Lea ablehnen?')).getByRole('button', { name: 'Ablehnen' }));
    await toast('Die Anfrage von Lea ist abgelehnt.');
  });

  it('offers no answer without the sharing backend', async () => {
    const data = sampleData(Date.now());
    data.security.alerts = [alert({ id: 'q', kind: 'access-request', request: asked() }), alert({ id: 'waits:infra', kind: 'vault-waits' })];
    const app = await renderApp({ data, sharing: false });
    await app.user.click(await nav().findByRole('button', { name: /^Meldungen/ }));
    expect(await screen.findByText('Lesen und schreiben, unbefristet. Ohne Angabe eines Grundes.')).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Zulassen|Ablehnen|Freigeben/ })).toBeNull();
    await app.user.click(nav().getByRole('button', { name: 'Familie & Organisation' }));
    await screen.findByRole('heading', { name: 'Regeln' });
    expect(screen.queryByRole('button', { name: 'Zugriff anfragen' })).toBeNull();
  });
});

describe('releasing a waiting vault (spec/03 AN-4)', () => {
  const waits = () => alert({ id: 'waits:infra', kind: 'vault-waits', severity: 'warning', name: '' });

  it('shows what the release accepts, and again after something changed', async () => {
    const app = await openAlerts(waits());
    await press(app, /^Freigeben …/);
    const d = await dialog('„Infrastruktur“ freigeben?');
    expect(await d.findByText('Nr. 6: Kim hat den Zugriff geändert (set-role)')).toBeTruthy();
    expect(d.getByText('Nr. 41: Kim hat Einträge geändert')).toBeTruthy();
    expect(d.getByText('1 Änderung davon sieht dieses Gerät zum ersten Mal.')).toBeTruthy();
    expect(d.getByText(/^Frag Kim persönlich/)).toBeTruthy();
    await expectAccessible();
    app.sharing.fail = 'changed';
    app.sharing.release = { ...app.sharing.release, entries: [], new: 0 };
    await app.user.click(d.getByRole('button', { name: 'Freigeben' }));
    await waitFor(() => {
      expect(d.queryByText(/^Nr\. 6/)).toBeNull();
      expect(d.getByText('Nr. 41: Kim hat Einträge geändert')).toBeTruthy();
    });
    expect(d.queryByText(/zum ersten Mal/)).toBeNull();
    await app.user.click(d.getByRole('button', { name: 'Freigeben' }));
    await toast('Der Tresor ist freigegeben.');
    expect(await screen.findByText('Keine Meldungen.')).toBeTruthy();
  });

  it('says who has to do it when the account may not', async () => {
    const app = await openAlerts(waits());
    app.sharing.release = { ...app.sharing.release, allowed: false };
    app.sharing.fail = 'unavailable';
    await press(app, /^Freigeben …/);
    const d = await dialog('„Infrastruktur“ freigeben?');
    await app.user.click(await d.findByRole('button', { name: 'Erneut versuchen' }));
    expect(await d.findByText('Freigeben kann nur ein anderer Verwalter des Tresors. Betroffen: Kim.')).toBeTruthy();
    expect(d.getByRole<HTMLButtonElement>('button', { name: 'Freigeben' }).disabled).toBe(true);
    await app.user.click(d.getByRole('button', { name: 'Abbrechen' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});

describe('asking for access (spec/15 AR-2, BG-3)', () => {
  async function openForm() {
    const app = await renderApp();
    const sharing = app.backend.sharing as FakeSharing;
    await app.user.click(screen.getByRole('button', { name: 'Familie & Organisation' }));
    const open = async () => {
      await app.user.click(await screen.findByRole('button', { name: 'Zugriff anfragen' }));
      return dialog('Zugriff anfragen');
    };
    return { ...app, sharing, open, form: await open() };
  }

  it('asks an admin for some days, and as somebody named for an emergency', async () => {
    const app = await openForm();
    const request = vi.spyOn(app.sharing, 'requestAccess');
    let { form } = app;
    const submit = () => form.getByRole<HTMLButtonElement>('button', { name: 'Anfragen' });
    expect(submit().disabled).toBe(true);
    expect(form.queryByText('Deine offenen Anfragen')).toBeNull();
    await app.user.type(form.getByLabelText('Kennung des Tresors'), ' 0c8bbe4c30345815 ');
    await app.user.selectOptions(form.getByLabelText('Recht'), 'Lesen und schreiben');
    await app.user.selectOptions(form.getByLabelText('Zugriff gilt'), 'bis zu einem Zeitpunkt …');
    expect(submit().disabled).toBe(true);
    const day = new Date(Date.now() + 72 * HOUR).toISOString().slice(0, 10);
    fireEvent.change(form.getByLabelText('Ende'), { target: { value: `${day}T14:00` } });
    const reason = form.getByLabelText('Grund (sehen die Verwalter)');
    fireEvent.change(reason, { target: { value: 'ü'.repeat(129) } });
    expect(form.getByRole('alert').textContent).toMatch(/^Der Grund ist zu lang/);
    expect(submit().disabled).toBe(true);
    fireEvent.change(reason, { target: { value: 'ü'.repeat(128) } });
    expect(submit().disabled).toBe(false);
    await app.user.clear(reason);
    await app.user.type(reason, 'Umzug');
    await expectAccessible();
    app.sharing.fail = 'invalid';
    await app.user.click(submit());
    expect((await form.findByRole('alert')).textContent).toBe('Das geht nicht. Prüfe die Kennung des Tresors.');
    app.sharing.fail = 'unavailable';
    await app.user.click(submit());
    await toast('Der Dienst ist gerade nicht erreichbar.');
    await app.user.click(submit());
    await toast('Angefragt. Sobald ein Verwalter zustimmt, erscheint der Tresor in der Übersicht.');
    expect(request).toHaveBeenLastCalledWith('0c8bbe4c30345815', 'write', new Date(`${day}T14:00`).toISOString(), 'Umzug', false);

    form = await app.open();
    const own = within(await form.findByRole('region', { name: 'Deine offenen Anfragen' }));
    expect(own.getByText('0c8bbe4c')).toBeTruthy();
    expect(own.getByText(/^bis .* Umzug$/)).toBeTruthy();
    await app.user.type(form.getByLabelText('Kennung des Tresors'), 'ab');
    await app.user.click(form.getByLabelText('Notfall'));
    await app.user.click(form.getByLabelText('Ein Verwalter entscheidet'));
    expect(form.getByLabelText('Zugriff gilt')).toBeTruthy();
    await app.user.click(form.getByLabelText('Notfall'));
    expect(form.queryByLabelText('Zugriff gilt')).toBeNull();
    await app.user.click(submit());
    await toast('Angefragt. Widerspricht niemand, erscheint der Tresor nach der Wartezeit in der Übersicht.');
    expect(request).toHaveBeenLastCalledWith('ab', 'read', '', '', true);
    form = await app.open();
    expect(within(await form.findByRole('region', { name: 'Deine offenen Anfragen' })).getAllByText('Notfall')).toHaveLength(1);
  });
});

describe('access for a time and in an emergency (spec/15 TG-1, BG-1)', () => {
  it('adds a person until a time, a group and an admin without an end', async () => {
    const app = await openAccess('Haushalt');
    const share = vi.spyOn(app.sharing, 'share');
    await press(app, 'Person oder Gruppe hinzufügen');
    const form = await dialog('Zu „Haushalt“ hinzufügen');
    expect(form.queryByLabelText('Zugriff gilt')).toBeNull();
    await app.user.selectOptions(form.getByLabelText('Person oder Gruppe'), 'Lea');
    await app.user.selectOptions(form.getByLabelText('Zugriff gilt'), 'bis zu einem Zeitpunkt …');
    expect(form.getByRole<HTMLButtonElement>('button', { name: 'Hinzufügen' }).disabled).toBe(true);
    await app.user.selectOptions(form.getByLabelText('Recht'), 'Verwalten');
    expect(form.queryByLabelText('Zugriff gilt')).toBeNull();
    await app.user.selectOptions(form.getByLabelText('Recht'), 'Nur lesen');
    await app.user.selectOptions(form.getByLabelText('Zugriff gilt'), '7 Tage');
    await app.user.click(form.getByRole('button', { name: 'Hinzufügen' }));
    await toast('Lea hat jetzt Zugriff auf „Haushalt“.');
    const until = share.mock.calls[0]?.[3] ?? '';
    expect(Math.round((Date.parse(until) - Date.now()) / HOUR)).toBe(7 * 24);
    expect(within((await screen.findByText('Lea')).closest('li')!).getByText(/^Nur lesen bis /)).toBeTruthy();
  });

  it('names somebody for emergencies and ends that', async () => {
    const app = await openAccess('Infrastruktur');
    const setUp = vi.spyOn(app.sharing, 'setUpEmergencyAccess');
    expect(screen.getByText('infra', { selector: 'code' })).toBeTruthy();
    expect(screen.getByText('Lass jemanden hinein, auch wenn gerade kein Verwalter zustimmen kann.')).toBeTruthy();
    await press(app, 'Einrichten …');
    let form = await dialog('Notfallzugriff einrichten');
    const submit = () => form.getByRole<HTMLButtonElement>('button', { name: 'Einrichten' });
    expect(submit().disabled).toBe(true);
    await app.user.selectOptions(form.getByLabelText('Person'), 'Lea');
    expect(form.getByText(/Sicherheitsnummer von Lea noch nicht verglichen/)).toBeTruthy();
    await app.user.selectOptions(form.getByLabelText('Wartezeit'), 'keine');
    expect(form.getByText('Ohne Wartezeit kann niemand rechtzeitig widersprechen.')).toBeTruthy();
    await app.user.selectOptions(form.getByLabelText('Wartezeit'), '15 Minuten');
    await app.user.selectOptions(form.getByLabelText('Zugriff dauert'), '7 Tage');
    await app.user.selectOptions(form.getByLabelText('Recht'), 'Lesen und schreiben');
    await expectAccessible();
    app.sharing.fail = 'invalid';
    await app.user.click(submit());
    expect((await form.findByRole('alert')).textContent).toMatch(/^Das geht nicht\. Die Person muss zur Organisation gehören/);
    app.sharing.fail = 'unavailable';
    await app.user.click(submit());
    await toast('Der Dienst ist gerade nicht erreichbar.');
    await app.user.click(submit());
    await toast('Lea kann im Notfall hinein.');
    expect(setUp).toHaveBeenLastCalledWith('infra', 'a4', 'write', 900, 604_800);
    expect(await screen.findByText('Wartezeit: 15 Minuten, Zugriff für 7 Tage')).toBeTruthy();
    await expectAccessible();

    // Who is named already is not offered again.
    await press(app, 'Einrichten …');
    form = await dialog('Notfallzugriff einrichten');
    expect(form.queryByRole('option', { name: 'Lea' })).toBeNull();
    await app.user.click(form.getByRole('button', { name: 'Abbrechen' }));

    for (const fail of ['unavailable', null] as const) {
      app.sharing.fail = fail;
      await press(app, 'Notfallzugriff von Lea beenden');
      const question = await dialog('Notfallzugriff von Lea beenden?');
      await app.user.click(question.getByRole('button', { name: 'Beenden' }));
      await toast(fail === null ? 'Der Notfallzugriff von Lea ist beendet.' : 'Der Dienst ist gerade nicht erreichbar.');
      await screen.findByRole('heading', { name: 'Notfallzugriff im Team' });
    }
    await waitFor(() => {
      expect(screen.queryByText(/^Wartezeit:/)).toBeNull();
    });

    // Who is in by now could read what is in the vault.
    await app.sharing.setUpEmergencyAccess('infra', 'a4', 'read', 0, 900);
    await app.sharing.share('infra', 'a4', 'read', inHours(1));
    await press(app, 'Zu den Einträgen');
    await press(app, 'Zugriff auf „Infrastruktur“');
    await app.user.click(await screen.findByRole('button', { name: 'Notfallzugriff von Lea beenden' }));
    await app.user.click((await dialog('Notfallzugriff von Lea beenden?')).getByRole('button', { name: 'Beenden' }));
    expect((await dialog('Lea hat keinen Zugriff mehr')).getAllByRole('listitem').length).toBeGreaterThan(0);
  });

  it('shows the setups to who does not manage the vault, without a change', async () => {
    const app = await renderApp({}, (b) => {
      const sharing = b.sharing as FakeSharing;
      const access = sharing.getAccess.bind(sharing);
      sharing.getAccess = async (id) => ({
        ...(await access(id)),
        manage: false,
        candidates: [],
        responders: [{ accountId: 'a4', name: 'Lea', pin: 'tofu', role: 'read', wait: 0, duration: 5400 }],
      });
    });
    await app.user.click(await nav().findByRole('button', { name: /^Infrastruktur/ }));
    await app.user.click(await screen.findByRole('button', { name: 'Zugriff auf „Infrastruktur“' }));
    expect(await screen.findByText('Wartezeit: keine, Zugriff für 90 Minuten')).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Einrichten|beenden/ })).toBeNull();
  });
});
