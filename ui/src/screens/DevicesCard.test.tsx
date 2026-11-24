import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { FakeSettings } from '../backend/fake-settings';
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
