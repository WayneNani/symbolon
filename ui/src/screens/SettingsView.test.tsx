import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { FakeBackend } from '../backend/fake';
import type { FakeSettings } from '../backend/fake-settings';
import { expectAccessible, renderApp, renderWithBackend } from '../test/helpers';
import { SettingsSection } from './SettingsView';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const view = () => within(screen.getByRole('region', { name: 'Einstellungen' }));

async function openView(prepare: (settings: FakeSettings) => void = () => undefined) {
  const app = await renderApp({}, (backend) => {
    prepare(backend.settings as FakeSettings);
  });
  await app.user.click(nav().getByRole('button', { name: 'Einstellungen' }));
  await screen.findByRole('heading', { name: 'Einstellungen', level: 2 });
  return { ...app, settings: app.backend.settings as FakeSettings };
}

describe('SettingsView', () => {
  it('changes the idle lock, the clipboard time and the breach check', async () => {
    const { user, settings } = await openView();
    const idle = await view().findByRole('combobox', { name: 'Sperren nach Leerlauf' });
    await expectAccessible();
    await user.selectOptions(idle, '15');
    await waitFor(async () => {
      expect((await settings.getSettings()).idleLockMinutes).toBe(15);
    });
    await user.selectOptions(view().getByRole('combobox', { name: 'Zwischenablage leeren nach' }), '60');
    await waitFor(async () => {
      expect((await settings.getSettings()).clipboardSeconds).toBe(60);
    });
    await user.click(view().getByRole('checkbox', { name: /Leak-Prüfung/ }));
    await waitFor(async () => {
      expect((await settings.getSettings()).breachCheck).toBe(true);
    });
    const notes = view().getByRole<HTMLInputElement>('checkbox', { name: /Meldungen auf diesem Computer zeigen/ });
    expect(notes.checked).toBe(true);
    await user.click(notes);
    await waitFor(async () => {
      expect((await settings.getSettings()).quiet).toBe(true);
    });
    expect(screen.getAllByText('Gespeichert').length).toBeGreaterThan(0);
  });

  it('shows a read-only breach check without a client and reports failures', async () => {
    const { user, settings } = await openView((s) => {
      s.setBreachAvailable(false);
    });
    const box = await view().findByRole('checkbox', { name: /Leak-Prüfung/ });
    expect((box as HTMLInputElement).disabled).toBe(true);
    expect(view().getByText('Diese Version bringt keine Leak-Prüfung mit.')).toBeTruthy();
    settings.fail = true;
    await user.selectOptions(view().getByRole('combobox', { name: 'Sperren nach Leerlauf' }), '1');
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    expect((await settings.getSettings()).idleLockMinutes).toBe(5);
    await expect(settings.setSettings({ idleLockMinutes: 99, clipboardSeconds: 30, breachCheck: false, breachAvailable: true, quiet: false })).rejects.toThrow();
  });

  it('loads the security report once for the devices and the recovery codes', async () => {
    const report = vi.spyOn(FakeBackend.prototype, 'getSecurityReport');
    await openView();
    expect(await view().findByText('dieses Gerät')).toBeTruthy();
    expect(view().getByText('6 von 8 Codes aktiv')).toBeTruthy();
    expect(report).toHaveBeenCalledOnce();
  });

  it('shows a failed load with a retry, and nothing without settings', async () => {
    const { user } = await openView((s) => {
      s.fail = true;
    });
    await user.click(await view().findByRole('button', { name: /erneut/i }));
    expect(await view().findByRole('combobox', { name: 'Sperren nach Leerlauf' })).toBeTruthy();
    const empty = renderWithBackend(<SettingsSection />, new FakeBackend({ locked: false, settings: false }));
    expect(empty.container.textContent).toBe('');
    const locked = new FakeBackend({ settings: true });
    await expect((locked.settings as FakeSettings).getSettings()).rejects.toThrow();
  });
});
