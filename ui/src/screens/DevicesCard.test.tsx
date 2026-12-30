import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { FAKE_PAIRING_CODE, type FakeSettings } from '../backend/fake-settings';
import { BackendError } from '../backend/types';
import { expectAccessible, renderApp } from '../test/helpers';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));

async function openDevices(prepare: (settings: FakeSettings) => void = () => undefined) {
  const app = await renderApp({}, (backend) => {
    prepare(backend.settings as FakeSettings);
  });
  await app.user.click(nav().getByRole('button', { name: 'Einstellungen' }));
  const card = within(await screen.findByRole('region', { name: 'Geräte' }));
  return { ...app, card, settings: app.backend.settings as FakeSettings };
}

describe('DevicesCard', () => {
  it('removes a device after showing what the removal does', async () => {
    const { user, card, backend } = await openDevices();
    expect(await card.findByText('dieses Gerät')).toBeTruthy();
    const remove = card.getAllByRole('button', { name: /entfernen$/ });
    const count = remove.length;
    await user.click(remove[0]!);
    const dialog = await screen.findByRole('dialog', { name: /entfernen\?$/ });
    expect(within(dialog).getByText(/1 Tresore bekommen einen neuen Schlüssel, 1 werden neu verankert/)).toBeTruthy();
    expect(within(dialog).getByText(/12 Einträge/)).toBeTruthy();
    await expectAccessible();
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    expect((await backend.getSecurityReport()).devices.length).toBe(count + 1);
    await user.click(card.getAllByRole('button', { name: /entfernen$/ })[0]!);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Entfernen' }));
    expect(await screen.findByText(/entfernt, das Konto hat neue Schlüssel/)).toBeTruthy();
    await waitFor(() => {
      expect(card.getAllByRole('button', { name: /entfernen$/ })).toHaveLength(count - 1);
    });
  });

  it('renames a device and keeps showing the name in the account log', async () => {
    const { user, card, settings } = await openDevices();
    const rename = async (from: string, to: string) => {
      await user.click(await card.findByRole('button', { name: `${from} umbenennen` }));
      const dialog = await screen.findByRole('dialog', { name: 'Umbenennen' });
      await user.clear(within(dialog).getByLabelText('Name'));
      await user.type(within(dialog).getByLabelText('Name'), to);
      await user.click(within(dialog).getByRole('button', { name: 'Speichern' }));
      expect(await card.findByRole('button', { name: `${to} umbenennen` })).toBeTruthy();
    };
    // A failure keeps the dialog and the name.
    await user.click(await card.findByRole('button', { name: 'iPhone umbenennen' }));
    settings.fail = true;
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Speichern' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Abbrechen' }));
    await rename('iPhone', 'Altes Handy');
    expect(card.getByText('Eingetragen als „iPhone“')).toBeTruthy();
    await expectAccessible();
    // The question before a removal names both: any own device could have given the new name.
    await user.click(card.getByRole('button', { name: 'Altes Handy entfernen' }));
    const dialog = await screen.findByRole('dialog', { name: '„Altes Handy“ entfernen?' });
    expect(dialog.textContent).toContain('Eingetragen als „iPhone“. Das Konto bekommt neue Schlüssel');
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    await rename('Altes Handy', 'iPhone');
    expect(card.queryByText(/^Eingetragen als/)).toBeNull();
    await expect(settings.renameDevice('nope', 'x')).rejects.toThrow('not-found');
  });

  it('reports failures of the plan, the removal and the list', async () => {
    const { user, card, settings, backend } = await openDevices();
    await card.findByText('dieses Gerät');
    const before = (await backend.getSecurityReport()).devices.length;
    settings.fail = true;
    await user.click(card.getAllByRole('button', { name: /entfernen$/ })[0]!);
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    await user.click(card.getAllByRole('button', { name: /entfernen$/ })[0]!);
    const dialog = await screen.findByRole('dialog');
    settings.fail = true;
    await user.click(within(dialog).getByRole('button', { name: 'Entfernen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect((await backend.getSecurityReport()).devices.length).toBe(before);
    await expect(settings.getRemovalPlan('nope')).rejects.toThrow();
    const current = (await backend.getSecurityReport()).devices.find((d) => d.current);
    await expect(settings.removeDevice(current?.id as string)).rejects.toThrow();
  });

  it('adds a device after showing which one asks', async () => {
    const { user, card, settings } = await openDevices();
    settings.fail = true;
    await user.click(card.getByRole('button', { name: 'Gerät hinzufügen' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    expect(card.queryByLabelText('Kopplungscode des neuen Geräts')).toBeNull(); // no window, no code
    await user.click(card.getByRole('button', { name: 'Gerät hinzufügen' }));
    const field = await card.findByLabelText<HTMLInputElement>('Kopplungscode des neuen Geräts');
    const next = card.getByRole<HTMLButtonElement>('button', { name: 'Weiter' });
    await user.type(field, '  ');
    expect(next.disabled).toBe(true);
    await user.type(field, 'falsch');
    await user.click(next);
    expect(await screen.findByText(/^Zu diesem Code wartet kein Gerät/)).toBeTruthy();
    expect(field.value).toBe('  falsch'); // a typing mistake can be corrected
    await expectAccessible();

    await user.clear(field);
    await user.type(field, FAKE_PAIRING_CODE);
    await user.click(next);
    const ask = await screen.findByRole('dialog', { name: '„Handy“ hinzufügen?' });
    expect(within(ask).getByText(/^Schlüsselspeicher: Hardware\. Bestätige nur/)).toBeTruthy();
    await expectAccessible();
    await user.click(within(ask).getByRole('button', { name: 'Abbrechen' }));
    expect(settings.pairing).toBeNull(); // declined
    expect(card.queryByText('Handy')).toBeNull();
    expect(field.value).toBe(''); // a code works once

    await user.type(field, FAKE_PAIRING_CODE);
    await user.click(next);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Hinzufügen' }));
    expect(await screen.findByText('„Handy“ ist jetzt ein Gerät deines Kontos.')).toBeTruthy();
    expect(await card.findByRole('button', { name: 'Handy entfernen' })).toBeTruthy();
    expect(card.queryByLabelText('Kopplungscode des neuen Geräts')).toBeNull();
  });

  it('adds nothing when the request changed or the form is closed', async () => {
    const { user, card, settings, backend } = await openDevices();
    const count = (await backend.getSecurityReport()).devices.length;
    await user.click(card.getByRole('button', { name: 'Gerät hinzufügen' }));
    await user.type(await card.findByLabelText('Kopplungscode des neuen Geräts'), FAKE_PAIRING_CODE);
    await user.click(card.getByRole('button', { name: 'Weiter' }));
    const ask = within(await screen.findByRole('dialog'));
    settings.pairing = { authorityId: 'other', name: 'Handy', storage: 'software' };
    await user.click(ask.getByRole('button', { name: 'Hinzufügen' }));
    expect(await screen.findByText(/^Die Anfrage hat sich geändert/)).toBeTruthy();
    expect((await backend.getSecurityReport()).devices.length).toBe(count);

    const receive = vi.spyOn(settings, 'receivePairing');
    receive.mockResolvedValueOnce({ authorityId: 'a', name: 'Alt', storage: 'software' });
    await user.type(card.getByLabelText('Kopplungscode des neuen Geräts'), 'x');
    await user.click(card.getByRole('button', { name: 'Weiter' }));
    const software = within(await screen.findByRole('dialog'));
    expect(software.getByText(/^Schlüsselspeicher: Software/)).toBeTruthy();
    await user.click(software.getByRole('button', { name: 'Hinzufügen' }));
    expect(await screen.findByText(/^Zu diesem Code wartet kein Gerät/)).toBeTruthy();
    receive.mockRejectedValueOnce(new BackendError('invalid'));
    await user.type(card.getByLabelText('Kopplungscode des neuen Geräts'), 'x');
    await user.click(card.getByRole('button', { name: 'Weiter' }));
    expect(await screen.findByText(/^Kein gültiger Kopplungscode/)).toBeTruthy();

    await user.click(card.getByRole('button', { name: 'Abbrechen' }));
    await user.click(card.getByRole('button', { name: 'Gerät hinzufügen' }));
    expect((await card.findByLabelText<HTMLInputElement>('Kopplungscode des neuen Geräts')).value).toBe('');
  });

  it('shows a list that does not load with a retry', async () => {
    const { card, user, backend } = await openDevices();
    expect(card).toBeTruthy();
    backend.setFailure('getSecurityReport', 'unavailable');
    await user.click(nav().getByRole('button', { name: /Sicherheit/ }));
    await user.click(nav().getByRole('button', { name: 'Einstellungen' }));
    const again = within(await screen.findByRole('region', { name: 'Geräte' }));
    backend.setFailure('getSecurityReport', null);
    await user.click(await again.findByRole('button', { name: /erneut/i }));
    expect(await again.findByText('dieses Gerät')).toBeTruthy();
  });
});
