import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { sampleData } from '../backend/sample';
import { expectAccessible, pending, renderApp } from '../test/helpers';

async function openSecurity(...args: Parameters<typeof renderApp>) {
  const app = await renderApp(...args);
  await app.user.click(screen.getByRole('button', { name: /^Sicherheit/ }));
  await screen.findByRole('heading', { name: 'Sicherheitscenter' });
  return app;
}

const card = (title: string) => within(screen.getByRole('heading', { name: title }).parentElement as HTMLElement);

describe('SecurityCenter', () => {
  it('shows counts, findings, devices and events and is accessible', async () => {
    await openSecurity();
    await screen.findByText('Passwörter in Leaks');
    const kpi = (label: string) =>
      within(screen.getByRole('list', { name: 'Kennzahlen' })).getByText(label).previousElementSibling?.textContent;
    expect(kpi('Passwörter in Leaks')).toBe('2');
    expect(kpi('mehrfach verwendet')).toBe('2');
    expect(kpi('alte Passwörter')).toBe('1');
    expect(kpi('Seiten können Passkeys')).toBe('1');
    expect(kpi('Seiten können 2FA')).toBe('1');
    expect(screen.getByText('6 / 8')).toBeTruthy();
    expect(screen.getByText(/^Leak-Prüfung \(Have I Been Pwned, k-Anonymität\): 6 von \d+ Passwörtern geprüft\.$/)).toBeTruthy();
    const todo = card('Zu erledigen');
    expect(todo.getAllByRole('listitem')).toHaveLength(6);
    expect(todo.getByRole('heading', { name: 'In Leaks gefunden · 2' })).toBeTruthy();
    expect(todo.getByRole('heading', { name: 'Mehrfach verwendet · 2' })).toBeTruthy();
    expect(todo.getByRole('heading', { name: 'Schwach · 2' })).toBeTruthy();
    expect(todo.getAllByText('41220-mal in Leaks gesehen')).toHaveLength(2);
    expect(todo.getAllByText('in 2 Einträgen')).toHaveLength(2);
    expect(todo.getAllByText('geschätzt 19 Bit')).toHaveLength(2);
    const hints = card('Hinweise');
    expect(hints.getAllByRole('listitem')).toHaveLength(3);
    expect(hints.getByText('seit 412 Tagen unverändert')).toBeTruthy();
    expect(hints.getByText('Die Seite bietet TOTP, der Eintrag hat keins.')).toBeTruthy();
    expect(hints.getByText('Die Seite bietet Passkeys, der Eintrag hat keinen.')).toBeTruthy();
    expect(hints.getByRole('heading', { name: 'Passkey möglich · 1' })).toBeTruthy();
    expect(card('Geräte und Passkeys').getByText('Geräteschlüssel im TPM · dieses Gerät')).toBeTruthy();
    expect(card('Geräte und Passkeys').getByText('Secure Enclave · vor 1 Stunde')).toBeTruthy();
    expect(card('Geräte und Passkeys').getByText('prüfen')).toBeTruthy();
    expect(card('Ereignisse').getByText('Passkey hinzugefügt: iCloud-Schlüsselbund')).toBeTruthy();
    expect(card('Ereignisse').getByText('Zur Gruppe „Infrastruktur“ hinzugefügt')).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain(
      'Neuer Passkey hinzugefügt: „iCloud-Schlüsselbund“ vor 1 Stunde. Warst du das?',
    );
    await expectAccessible();
  });

  it('confirms an alert and updates the sidebar badge', async () => {
    const { user } = await openSecurity();
    await user.click(await screen.findByRole('button', { name: 'Ja, das war ich' }));
    await waitFor(() => {
      expect(screen.queryByRole('alert')).toBeNull();
    });
    expect(card('Geräte und Passkeys').queryByText('prüfen')).toBeNull();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^Sicherheit/ }).textContent).toBe('Sicherheit ');
    });
  });

  it('rejects an alert, removes the passkey and logs it', async () => {
    const { user } = await openSecurity();
    await user.click(await screen.findByRole('button', { name: 'Nein, sofort entfernen und Codes erneuern' }));
    expect(await card('Ereignisse').findByText('Entfernt: iCloud-Schlüsselbund')).toBeTruthy();
    expect(card('Geräte und Passkeys').queryByText('iCloud-Schlüsselbund')).toBeNull();
  });

  it('reports a failed decision', async () => {
    const { user, backend } = await openSecurity();
    backend.setFailure('resolveAlert', 'unavailable');
    await user.click(await screen.findByRole('button', { name: 'Ja, das war ich' }));
    await waitFor(() => {
      expect(screen.getAllByRole('status').at(-1)?.textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
  });

  it('opens a finding in the item view', async () => {
    const { user } = await openSecurity();
    await user.click((await screen.findAllByRole('button', { name: '„Mail“ öffnen' }))[0] as HTMLElement);
    expect(await screen.findByRole('heading', { name: 'Mail' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
  });

  it('shows empty findings, hints and events', async () => {
    const data = sampleData(Date.now());
    data.items = data.items.map((item) => ({ ...item, badges: [], health: {} }));
    data.security.events = [];
    data.security.alerts = [];
    await openSecurity({ data });
    expect(await screen.findByText('Keine geleakten, mehrfach verwendeten oder schwachen Passwörter.')).toBeTruthy();
    expect(screen.getByText('Keine Hinweise.')).toBeTruthy();
    expect(screen.getByText('Noch keine Ereignisse.')).toBeTruthy();
    await expectAccessible();
  });

  it('shows only hints when there is no problem, with the singular forms', async () => {
    const data = sampleData(Date.now());
    data.items = data.items.map((item) => ({ ...item, health: item.detail.id === 'bank' ? { oldDays: 1 } : {} }));
    await openSecurity({ data });
    expect(await screen.findByText('Keine geleakten, mehrfach verwendeten oder schwachen Passwörter.')).toBeTruthy();
    expect(card('Hinweise').getByText('seit 1 Tag unverändert')).toBeTruthy();
  });

  it('states the breach check: incomplete, skipped and off', async () => {
    for (const [status, text] of [
      ['incomplete', /^Leak-Prüfung unvollständig: 2 von \d+ Passwörtern geprüft\. Die übrigen gelten nicht als sicher\.$/],
      ['skipped', /^Leak-Prüfung übersprungen \(ohne Netz\)\.$/],
      ['off', /^Leak-Prüfung ist auf diesem Gerät ausgeschaltet\.$/],
    ] as const) {
      const data = sampleData(Date.now());
      data.security.breachCheck = { status, checked: 2 };
      const { unmount } = await openSecurity({ data });
      const line = await screen.findByText(text);
      expect(line.className.includes('text-bad')).toBe(status === 'incomplete');
      unmount();
    }
  });

  it('opens a hint in the item view', async () => {
    const { user } = await openSecurity();
    await user.click(await screen.findByRole('button', { name: '„Bank“ öffnen' }));
    expect(await screen.findByRole('heading', { name: 'Bank' })).toBeTruthy();
  });

  it('shows loading and error states with retry', async () => {
    const { user, backend } = await openSecurity({}, (b) => {
      b.setFailure('getSecurityReport', 'integrity');
    });
    expect((await screen.findByRole('alert')).textContent).toContain('Die Prüfung ist fehlgeschlagen.');
    backend.setFailure('getSecurityReport', null);
    vi.spyOn(backend, 'getSecurityReport').mockReturnValueOnce(pending());
    await user.click(screen.getByRole('button', { name: 'Erneut versuchen' }));
    expect(await screen.findByText('Wird geladen …')).toBeTruthy();
  });
});
