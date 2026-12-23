import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { sampleData } from '../backend/sample';
import type { SecurityAlert } from '../backend/types';
import { expectAccessible, pending, renderApp } from '../test/helpers';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));

async function openAlerts(...args: Parameters<typeof renderApp>) {
  const app = await renderApp(...args);
  await app.user.click(await nav().findByRole('button', { name: /^Meldungen/ }));
  await screen.findByRole('heading', { name: 'Meldungen', level: 2 });
  return app;
}

const at = new Date(Date.now() - 3_600_000).toISOString();
const until = new Date(Date.now() + 1_800_000).toISOString();

function alert(partial: Partial<SecurityAlert> & Pick<SecurityAlert, 'id' | 'kind'>): SecurityAlert {
  return { severity: 'warning', name: '', vault: null, detail: '', changes: [], at: null, until: null, decision: null, ...partial };
}

/** One alert of every kind, as the Go side produces them. */
function everyKind(): SecurityAlert[] {
  return [
    alert({ id: 'transparency-alarm', kind: 'transparency-alarm', severity: 'alarm', name: 'bob', detail: 'conflict', at, decision: 'accept' }),
    alert({ id: 'request:1', kind: 'breakglass-request', severity: 'alarm', name: 'Bob', vault: 'Ops', detail: 'pager', at, until }),
    alert({ id: 'request:2', kind: 'breakglass-request', severity: 'alarm', name: 'Carol', vault: 'Ops', detail: 'wiki', at }),
    alert({ id: 'transparency-conflicts', kind: 'transparency-conflicts', detail: '2', decision: 'accept' }),
    alert({ id: 'witness:ab', kind: 'witness-stale', name: 'abababababababab', at }),
    alert({ id: 'own-unwitnessed', kind: 'own-unwitnessed' }),
    alert({
      id: 'account:3:13',
      kind: 'account-change',
      name: 'phone',
      at,
      decision: 'acknowledge',
      changes: [
        ...Array.from({ length: 8 }, (_, i) => ({ seq: 3 + i, type: 'add-authority' as const, subject: 'r', kind: 'recovery' })),
        { seq: 11, type: 'remove-authority', subject: 'Altes Tablet', kind: 'device' },
        { seq: 12, type: 'rotate', subject: '', kind: '' },
        { seq: 13, type: 'add-authority', subject: 'Tablet', kind: 'device' },
      ],
    }),
    alert({ id: 'unseen:1', kind: 'device-unseen', name: 'Tablet' }),
    alert({ id: 'followup:1', kind: 'access-check-failed', vault: 'Ops', detail: 'unavailable' }),
    alert({ id: 'event:1', kind: 'breakglass-released', name: 'Bob', vault: 'Ops', at, until, decision: 'acknowledge' }),
    alert({ id: 'request:3', kind: 'access-request', severity: 'info', name: 'Dave', vault: 'Ops', detail: 'audit', at }),
    alert({ id: 'event:2', kind: 'grant-expired', severity: 'info', name: 'Bob', vault: 'Ops', at, decision: 'acknowledge' }),
  ];
}

describe('AlertsView', () => {
  it('shows every kind of alert and is accessible', async () => {
    const data = sampleData(Date.now());
    data.security.alerts = everyKind();
    await openAlerts({ data });
    const list = within(screen.getByRole('list', { name: 'Meldungen' }));
    expect(list.getAllByRole('listitem')).toHaveLength(12);
    expect(list.getByRole('heading', { name: 'Transparenz-Alarm' })).toBeTruthy();
    expect(list.getByText('Für ein Konto stehen zwei verschiedene Einträge an derselben Stelle.')).toBeTruthy();
    expect(list.getByText('Betrifft das Konto bob.')).toBeTruthy();
    expect(list.getByText(/^Grund: pager\. Die Freigabe erfolgt automatisch nach der Wartezeit, frühestens in 30 Minuten\./)).toBeTruthy();
    expect(list.getByText(/^Grund: wiki\. Die Einrichtung wurde inzwischen beendet/)).toBeTruthy();
    expect(list.getByText('Der Server hat für Konten 2 Mal zwei verschiedene Einträge an derselben Stelle protokolliert.')).toBeTruthy();
    expect(list.getByRole('heading', { name: 'Zeuge abababababababab… ohne aktuelle Gegenzeichnung' })).toBeTruthy();
    expect(list.getByRole('heading', { name: 'Neuester Konto-Eintrag nicht bezeugt' })).toBeTruthy();
    expect(list.getByRole('heading', { name: 'Änderung am Konto durch „phone“' })).toBeTruthy();
    expect(list.getByText('8× Wiederherstellungscode hinzugefügt')).toBeTruthy();
    expect(list.getByText('„Altes Tablet“ entfernt')).toBeTruthy();
    expect(list.getByText('Kontoschlüssel erneuert')).toBeTruthy();
    expect(list.getByText('Gerät „Tablet“ hinzugefügt')).toBeTruthy();
    expect(list.getByRole('heading', { name: '„Tablet“ seit 7 Tagen nicht gesehen' })).toBeTruthy();
    expect(list.getByText(/Der Dienst ist gerade nicht erreichbar\. Der nächste Abgleich/)).toBeTruthy();
    expect(list.getByRole('heading', { name: 'Notfallzugriff freigegeben: Bob in „Ops“' })).toBeTruthy();
    expect(list.getByRole('heading', { name: 'Zugriffsanfrage von Dave für „Ops“' })).toBeTruthy();
    expect(list.getByRole('heading', { name: 'Befristeter Zugriff von Bob auf „Ops“ beendet' })).toBeTruthy();
    expect(list.getAllByText('Verschwindet, sobald die Ursache behoben ist.')).toHaveLength(7);
    // The alarm shows as a banner and on the sidebar entry.
    expect(screen.getByRole('alert').textContent).toContain('Sicherheitsalarm');
    expect(nav().getByRole('button', { name: 'Meldungen 12 offene Meldungen' })).toBeTruthy();
    await expectAccessible();
  });

  it('names sign-ins the account log does not list and ends one after a question', async () => {
    const data = sampleData(Date.now());
    data.security.alerts = [
      alert({ id: 'registration:1', kind: 'registration-unknown', name: 'abcd0102', detail: 'device', at, decision: 'end' }),
      alert({ id: 'registration:2', kind: 'registration-recent', severity: 'info', name: 'bbbb0102', detail: 'passkey', at, decision: 'end' }),
      alert({ id: 'registration:3', kind: 'registration-removed', name: 'cccc0102', detail: 'credential', at, decision: 'end' }),
      alert({ id: 'registration:4', kind: 'registration-changed', name: 'dddd0102', detail: 'later-kind', at }),
      alert({ id: 'registration-truncated', kind: 'registration-truncated' }),
      alert({ id: 'registration-check-failed', kind: 'registration-check-failed', detail: 'unavailable' }),
    ];
    const { user, backend } = await openAlerts({ data });
    const list = within(screen.getByRole('list', { name: 'Meldungen' }));
    expect(list.getByRole('heading', { name: 'Neue Anmeldung beim Server: Passkey bbbb0102…' })).toBeTruthy();
    expect(list.getByRole('heading', { name: 'Entfernt, aber noch angemeldet: Passkey-Anmeldung cccc0102…' })).toBeTruthy();
    expect(list.getByRole('heading', { name: 'Anderer Schlüssel beim Server: Schlüssel dddd0102…' })).toBeTruthy();
    expect(list.getByText(/^Der Server meldet mehr Anmeldungen/)).toBeTruthy();
    expect(list.getByText(/konnte nicht geprüft werden: Der Dienst ist gerade nicht erreichbar\./)).toBeTruthy();
    expect(list.getAllByRole('button')).toHaveLength(3); // one the log lists cannot be ended here
    await expectAccessible();
    const title = 'Unbekannte Anmeldung beim Server: Gerät abcd0102…';
    await user.click(list.getByRole('button', { name: `Anmeldung beenden … ${title}` }));
    let dialog = within(await screen.findByRole('dialog', { name: 'Gerät abcd0102… beim Server abmelden?' }));
    await expectAccessible();
    await user.click(dialog.getByRole('button', { name: 'Abbrechen' }));
    expect(list.getByRole('heading', { name: title })).toBeTruthy();
    backend.setFailure('resolveAlert', 'unavailable');
    await user.click(list.getByRole('button', { name: `Anmeldung beenden … ${title}` }));
    dialog = within(await screen.findByRole('dialog'));
    await user.click(dialog.getByRole('button', { name: 'Anmeldung beenden' }));
    await waitFor(() => {
      expect(screen.getAllByRole('status').at(-1)?.textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
    expect(list.getByRole('heading', { name: title })).toBeTruthy();
    backend.setFailure('resolveAlert', null);
    await user.click(list.getByRole('button', { name: `Anmeldung beenden … ${title}` }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Anmeldung beenden' }));
    expect(await screen.findByText('Anmeldung beendet.')).toBeTruthy();
    await waitFor(() => {
      expect(list.queryByRole('heading', { name: title })).toBeNull();
    });
  });

  it('claims nothing an alert does not say', async () => {
    const data = sampleData(Date.now());
    data.security.alerts = [
      alert({ id: 'transparency-alarm', kind: 'transparency-alarm', severity: 'alarm', detail: 'conflict', decision: 'accept' }),
      alert({ id: 'emergency:1', kind: 'emergency-request', severity: 'alarm', name: 'Bob', at, until, decision: 'veto' }),
    ];
    await openAlerts({ data });
    const [alarm, request] = within(screen.getByRole('list', { name: 'Meldungen' })).getAllByRole('listitem');
    expect(alarm!.textContent).not.toMatch(/Betrifft das Konto/);
    expect(request!.textContent).not.toMatch(/ließ sich nicht prüfen|kann nicht widersprechen/);
  });

  it('warns about emergency requests and vetoes them after a question', async () => {
    const data = sampleData(Date.now());
    data.security.alerts = [
      alert({ id: 'emergency:1', kind: 'emergency-request', severity: 'alarm', name: 'Bob', at, decision: 'veto' }),
      alert({ id: 'emergency:2', kind: 'emergency-request', severity: 'alarm', name: 'eeee0102', detail: 'unverified', at }),
      alert({ id: 'emergency-used:1', kind: 'emergency-used', severity: 'alarm', name: 'Bobs PC', at }),
      alert({ id: 'emergency-more:own', kind: 'emergency-more', severity: 'alarm', name: 'own', detail: '3' }),
      alert({ id: 'emergency-more:trustee', kind: 'emergency-more', severity: 'info', name: 'trustee', detail: '1' }),
      alert({ id: 'emergency-truncated-own', kind: 'emergency-truncated-own' }),
      alert({ id: 'emergency-check-failed', kind: 'emergency-check-failed', detail: 'unavailable' }),
      alert({ id: 'emergency:3', kind: 'emergency-trustee', severity: 'info', name: 'Carol', detail: 'Dave', at, until }),
      alert({ id: 'emergency-unverified', kind: 'emergency-unverified', severity: 'info', detail: '2' }),
      alert({ id: 'emergency-truncated', kind: 'emergency-truncated', severity: 'info' }),
    ];
    const { user } = await openAlerts({ data });
    const list = within(screen.getByRole('list', { name: 'Meldungen' }));
    expect(screen.getByRole('alert').textContent).toBe('Sicherheitsalarm: Bitte prüfe jetzt die Meldungen.');
    expect(list.getByText(/^Diese Anfrage ließ sich nicht prüfen/)).toBeTruthy();
    expect(list.getAllByText(/^Dieses Gerät kann nicht widersprechen/)).toHaveLength(1);
    expect(list.getByRole('heading', { name: 'Notfallzugriff wurde benutzt: „Bobs PC“' })).toBeTruthy();
    expect(list.getByRole('heading', { name: '3 weitere Notfallanfragen gegen dein Konto' })).toBeTruthy();
    expect(list.getByRole('heading', { name: '1 weitere Notfallanfrage deiner Kontakte' })).toBeTruthy();
    expect(list.getByRole('heading', { name: 'Notfallanfrage von Carol für Dave' })).toBeTruthy();
    expect(list.getByText(/Freigeben kannst du in (29|30) Minuten: symbolon emergency approve\./)).toBeTruthy();
    expect(list.getByRole('heading', { name: '2 Notfallanfragen für andere Konten nicht prüfbar' })).toBeTruthy();
    await expectAccessible();
    const title = 'Notfallzugriff auf dein Konto angefragt: Bob';
    await user.click(list.getByRole('button', { name: `Widersprechen … ${title}` }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Notfallzugriff ablehnen?' }));
    await user.click(dialog.getByRole('button', { name: 'Widersprechen' }));
    expect(await screen.findByText('Widersprochen: Der Notfallzugang ist entfernt.')).toBeTruthy();
    await waitFor(() => {
      expect(list.queryByRole('heading', { name: title })).toBeNull();
    });
  });

  it('acknowledges an account change; the badge and the history follow', async () => {
    const { user } = await openAlerts();
    expect(nav().getByRole('button', { name: 'Meldungen 1 offene Meldung' })).toBeTruthy();
    await user.click(screen.getByRole('button', { name: '„Änderung am Konto durch „iPhone““ zur Kenntnis nehmen' }));
    expect(await screen.findByText('Keine Meldungen.')).toBeTruthy();
    await waitFor(() => {
      expect(nav().getByRole('button', { name: 'Meldungen' })).toBeTruthy();
    });
    expect(screen.getAllByRole('status').at(-1)?.textContent).toBe('Zur Kenntnis genommen.');
  });

  it('reports a failed acknowledgement and keeps the alert', async () => {
    const { user, backend } = await openAlerts();
    backend.setFailure('resolveAlert', 'unavailable');
    await user.click(screen.getByRole('button', { name: /zur Kenntnis nehmen$/ }));
    await waitFor(() => {
      expect(screen.getAllByRole('status').at(-1)?.textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
    expect(screen.getByRole('heading', { name: 'Änderung am Konto durch „iPhone“' })).toBeTruthy();
  });

  it('accepts a transparency alarm only after the evidence and the check box', async () => {
    const { user, backend } = await openAlerts({}, (b) => {
      b.raiseTransparencyAlarm('split');
    });
    const banner = screen.getByRole('alert');
    expect(within(banner).queryByRole('button')).toBeNull(); // already on the alerts view
    await user.click(screen.getByRole('button', { name: 'Prüfen und bestätigen …' }));
    const dialog = await screen.findByRole('dialog', { name: 'Transparenz-Alarm bestätigen?' });
    expect(await within(dialog).findByText('Alarm „split“ bei Baumgröße 1042 (andere Größe 1000).')).toBeTruthy();
    expect(within(dialog).getByText('Das Transparenzprotokoll widerspricht dem Log dieses Kontos.')).toBeTruthy();
    await expectAccessible();
    const confirm = within(dialog).getByRole('button', { name: 'Alarm bestätigen' });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    // The server still lies: the new scan finds a contradiction again, the alarm stays.
    (backend.transparency as NonNullable<typeof backend.transparency>).lying = true;
    await user.click(within(dialog).getByRole('checkbox', { name: 'Ich kenne die Ursache und habe sie geprüft.' }));
    await user.click(confirm);
    expect(await within(dialog).findByText('Die neue Prüfung fand wieder einen Widerspruch. Der Alarm bleibt.')).toBeTruthy();
    (backend.transparency as NonNullable<typeof backend.transparency>).lying = false;
    backend.setFailure('resolveAlert', 'unavailable');
    await user.click(confirm);
    expect(await within(dialog).findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    backend.setFailure('resolveAlert', null);
    await user.click(confirm);
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    await waitFor(() => {
      expect(screen.queryByRole('heading', { name: 'Transparenz-Alarm' })).toBeNull();
    });
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('cancels the acceptance', async () => {
    const { user } = await openAlerts({ transparency: false }, (b) => {
      b.raiseTransparencyAlarm('rollback');
    });
    await user.click(screen.getByRole('button', { name: 'Prüfen und bestätigen …' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).queryByRole('region', { name: 'Befund' })).toBeNull();
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(screen.getByRole('heading', { name: 'Transparenz-Alarm' })).toBeTruthy();
  });

  it('shows the evidence loading and failing', async () => {
    const { user, backend } = await openAlerts({}, (b) => {
      b.raiseTransparencyAlarm('rollback');
    });
    const transparency = backend.transparency as NonNullable<typeof backend.transparency>;
    transparency.fail = 'unavailable';
    await user.click(screen.getByRole('button', { name: 'Prüfen und bestätigen …' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    vi.spyOn(transparency, 'getTransparency').mockReturnValueOnce(pending());
    await user.click(within(dialog).getByRole('button', { name: 'Erneut versuchen' }));
    expect(await within(dialog).findByText('Wird geladen …')).toBeTruthy();
  });

  it('opens the alerts from the banner on another view', async () => {
    const { user } = await renderApp({}, (b) => {
      b.raiseTransparencyAlarm('unlogged');
    });
    await user.click(await screen.findByRole('button', { name: 'Meldungen öffnen' }));
    expect(await screen.findByRole('heading', { name: 'Transparenz-Alarm' })).toBeTruthy();
  });

  it('shows loading and error states with retry', async () => {
    const { user, backend } = await renderApp({}, (b) => {
      b.setFailure('getAlerts', 'integrity');
    });
    await user.click(await nav().findByRole('button', { name: /^Meldungen/ }));
    expect((await screen.findByRole('alert')).textContent).toContain('Die Prüfung ist fehlgeschlagen.');
    backend.setFailure('getAlerts', null);
    vi.spyOn(backend, 'getAlerts').mockReturnValueOnce(pending());
    await user.click(screen.getByRole('button', { name: 'Erneut versuchen' }));
    expect(await screen.findByText('Wird geladen …')).toBeTruthy();
  });
});
