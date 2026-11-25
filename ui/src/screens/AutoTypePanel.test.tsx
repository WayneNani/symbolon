import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { FakeBackend } from '../backend/fake';
import { DEFAULT_SEQUENCE, FakeAutoType, fakeSequenceValid } from '../backend/fake-autotype';
import type { AutoTypeReason } from '../backend/autotype-types';
import { expectAccessible, renderApp, renderWithBackend } from '../test/helpers';
import { AutoTypePanel, AutoTypeSection, AutoTypeSettingsCard, AutoTypeSettingsSection } from './AutoTypePanel';

const ITEM = 'v:i';

function fake(reason: AutoTypeReason = '', locked = false): FakeAutoType {
  return new FakeAutoType(
    () => locked,
    (id) => id === ITEM,
    reason,
  );
}

function panel(autoType: FakeAutoType) {
  const user = userEvent.setup();
  renderWithBackend(<AutoTypePanel autoType={autoType} itemId={ITEM} />);
  return user;
}

const region = () => within(screen.getByRole('region', { name: 'Auto-Type' }));

describe('AutoTypePanel', () => {
  it('shows nothing while Auto-Type is off', async () => {
    const autoType = fake();
    const { container } = renderWithBackend(<AutoTypePanel autoType={autoType} itemId={ITEM} />);
    await waitFor(() => {
      expect(container.querySelector('section')).toBeNull();
    });
  });

  it('types and reports the outcome, with the consent hint', async () => {
    const autoType = fake();
    await autoType.setEnabled(true);
    const user = panel(autoType);
    const run = await region().findByRole('button', { name: 'In das vorige Fenster tippen' });
    expect(region().getByText(/fragt das System, ob Symbolon die Tastatur steuern darf/)).toBeTruthy();
    expect(region().getByText(/nach 3 s/)).toBeTruthy();
    await expectAccessible();
    await user.click(run);
    expect(await screen.findByText('Eingetippt')).toBeTruthy();
    expect(autoType.runs).toEqual([ITEM]);
  });

  it('shows the countdown with cancel and the abort reasons', async () => {
    const autoType = fake();
    await autoType.setEnabled(true);
    autoType.hold = true;
    const user = panel(autoType);
    await user.click(await region().findByRole('button', { name: 'In das vorige Fenster tippen' }));
    expect(region().getByRole('status').textContent).toContain('Tippt gleich');
    await user.click(region().getByRole('button', { name: 'Abbrechen' }));
    expect(await screen.findByText('Auto-Type abgebrochen')).toBeTruthy();
    for (const [reason, text] of [
      ['focus', /Symbolon hatte den Fokus/],
      ['locked', /wurde gesperrt/],
      ['keyboard', /eine Taste nicht angenommen/],
      ['closed', /Tastaturzugriff beendet/],
    ] as const) {
      await user.click(region().getByRole('button', { name: 'In das vorige Fenster tippen' }));
      autoType.finish({ outcome: 'aborted', reason, tokens: 1 });
      expect(await screen.findByText(text)).toBeTruthy();
    }
    autoType.failNext('cancel', 'unknown');
    await user.click(region().getByRole('button', { name: 'In das vorige Fenster tippen' }));
    await user.click(region().getByRole('button', { name: 'Abbrechen' }));
    expect(await screen.findByText('Etwas ist schiefgegangen.')).toBeTruthy();
    autoType.finish({ outcome: 'typed', reason: '', tokens: 4 });
  });

  it('explains refusals', async () => {
    const autoType = fake();
    await autoType.setEnabled(true);
    const user = panel(autoType);
    for (const [code, text] of [
      ['cancelled', 'Das System hat den Tastaturzugriff nicht erlaubt.'],
      ['not-found', 'Der Eintrag hat keinen Wert für ein Feld der Sequenz.'],
      ['invalid', /Zeilenumbrüche oder Steuerzeichen/],
      ['quota', /Ein Limit ist erreicht/],
    ] as const) {
      autoType.failNext('run', code);
      await user.click(await region().findByRole('button', { name: 'In das vorige Fenster tippen' }));
      expect(await screen.findByText(text)).toBeTruthy();
    }
  });

  it('edits the sequence', async () => {
    const autoType = fake();
    await autoType.setEnabled(true);
    const user = panel(autoType);
    const input = await region().findByRole<HTMLInputElement>('textbox', { name: 'Sequenz' });
    expect(input.value).toBe(DEFAULT_SEQUENCE);
    expect(region().queryByRole('button', { name: 'Standard' })).toBeNull();
    await user.clear(input);
    await user.type(input, 'hello{{PASSWORD}');
    await user.click(region().getByRole('button', { name: 'Sequenz speichern' }));
    expect(await region().findByRole('alert')).toBeTruthy();
    expect(input.getAttribute('aria-invalid')).toBe('true');
    await user.type(input, 'x');
    expect(region().queryByRole('alert')).toBeNull();
    await user.clear(input);
    await user.type(input, '{{PASSWORD}{{ENTER}');
    await user.click(region().getByRole('button', { name: 'Sequenz speichern' }));
    expect(await screen.findByText('Sequenz gespeichert')).toBeTruthy();
    expect(await autoType.getItem(ITEM)).toEqual({ sequence: '{PASSWORD}{ENTER}', custom: true });
    await expectAccessible();
    await user.click(await region().findByRole('button', { name: 'Standard' }));
    await waitFor(async () => {
      expect((await autoType.getItem(ITEM)).custom).toBe(false);
    });
    autoType.failNext('setItem', 'locked');
    await user.click(region().getByRole('button', { name: 'Sequenz speichern' }));
    expect(await screen.findByText(/gesperrt/)).toBeTruthy();
  });

  it('shows why it cannot type and a failed load', async () => {
    for (const [reason, text] of [
      ['x11', /nur unter Wayland/],
      ['not-wayland', /nur in einer Wayland-Sitzung/],
      ['no-portal', /keine Fernsteuerung der Tastatur/],
    ] as const) {
      const autoType = fake(reason);
      await autoType.setEnabled(true);
      const view = renderWithBackend(<AutoTypePanel autoType={autoType} itemId={ITEM} />);
      expect(await screen.findByText(text)).toBeTruthy();
      expect(screen.queryByRole('button', { name: 'In das vorige Fenster tippen' })).toBeNull();
      view.unmount();
    }
    const autoType = fake();
    autoType.failNext('getStatus', 'locked');
    const user = panel(autoType);
    await autoType.setEnabled(true);
    await user.click(await region().findByRole('button', { name: /erneut/i }));
    expect(await region().findByRole('button', { name: 'In das vorige Fenster tippen' })).toBeTruthy();
  });

  it('appears in a login item of the app only when switched on', async () => {
    const { user, backend } = await renderApp();
    await user.click(await screen.findByRole('button', { name: /^Forgejo Favorit/ }));
    await screen.findByRole('heading', { name: 'Forgejo' });
    expect(screen.queryByRole('region', { name: 'Auto-Type' })).toBeNull();
    await backend.autoType?.setEnabled(true);
    await user.click(screen.getByRole('button', { name: /^Forgejo Favorit/ }));
    const none = renderWithBackend(<AutoTypeSection itemId={ITEM} />, new FakeBackend({ locked: false, autoType: false }));
    expect(none.container.querySelector('section')).toBeNull();
  });
});

describe('AutoTypeSettingsCard', () => {
  const card = () => within(screen.getByRole('region', { name: 'Auto-Type' }));

  it('switches Auto-Type on and off and explains consent and limits', async () => {
    const autoType = fake();
    const user = userEvent.setup();
    renderWithBackend(<AutoTypeSettingsCard autoType={autoType} />);
    const toggle = await card().findByRole<HTMLInputElement>('switch', { name: 'Auto-Type in andere Programme' });
    expect(toggle.checked).toBe(false);
    expect(card().getByText(/Die Zwischenablage wird nicht benutzt/)).toBeTruthy();
    expect(card().getByText(/fragt das System in einem eigenen Dialog/)).toBeTruthy();
    expect(card().getByText(/XWayland/)).toBeTruthy();
    await expectAccessible();
    await user.click(toggle);
    expect(await screen.findByText('Auto-Type eingeschaltet')).toBeTruthy();
    expect((await autoType.getStatus()).enabled).toBe(true);
    await user.click(await card().findByRole('switch'));
    expect(await screen.findByText('Auto-Type ausgeschaltet')).toBeTruthy();
    autoType.failNext('setEnabled', 'unavailable');
    await user.click(await card().findByRole('switch'));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
  });

  it('shows the reason, a failed load, and nothing where there is no Auto-Type', async () => {
    const x11 = fake('x11');
    const view = renderWithBackend(<AutoTypeSettingsCard autoType={x11} />);
    expect(await screen.findByText(/nur unter Wayland/)).toBeTruthy();
    view.unmount();
    const none = renderWithBackend(<AutoTypeSettingsCard autoType={fake('unsupported')} />);
    await waitFor(() => {
      expect(none.container.querySelector('section')).toBeNull();
    });
    none.unmount();
    const failing = fake();
    failing.failNext('getStatus', 'locked');
    const user = userEvent.setup();
    renderWithBackend(<AutoTypeSettingsCard autoType={failing} />);
    await user.click(await card().findByRole('button', { name: /erneut/i }));
    expect(await card().findByRole('switch')).toBeTruthy();
    const absent = renderWithBackend(<AutoTypeSettingsSection />, new FakeBackend({ locked: false, autoType: false }));
    expect(absent.container.querySelector('section')).toBeNull();
  });

  it('is part of the settings view', async () => {
    const { user } = await renderApp();
    await user.click(screen.getByRole('button', { name: 'Einstellungen' }));
    expect(await screen.findByRole('switch', { name: 'Auto-Type in andere Programme' })).toBeTruthy();
  });
});

describe('FakeAutoType', () => {
  it('checks sequences like the backend and refuses runs', async () => {
    expect(fakeSequenceValid(DEFAULT_SEQUENCE)).toBe(true);
    expect(fakeSequenceValid('{TOTP}{DELAY:5000}')).toBe(true);
    for (const bad of ['', '{TAB}', 'x{PASSWORD}', '{PASSWORD}{DELAY:5001}', '{TAB}'.repeat(32) + '{TOTP}', 'x'.repeat(257)]) {
      expect(fakeSequenceValid(bad)).toBe(false);
    }
    const locked = fake('', true);
    await expect(locked.run(ITEM)).rejects.toThrow('locked');
    await expect(locked.getItem(ITEM)).rejects.toThrow('locked');
    const autoType = fake();
    await expect(autoType.run('nope')).rejects.toThrow('not-found');
    await expect(autoType.run(ITEM)).rejects.toThrow('unavailable');
    await autoType.setEnabled(true);
    autoType.hold = true;
    const first = autoType.run(ITEM);
    await expect(autoType.run(ITEM)).rejects.toThrow('invalid');
    await autoType.cancel();
    await expect(first).resolves.toEqual({ outcome: 'aborted', reason: 'cancelled', tokens: 0 });
    await expect(autoType.setItem('nope', '{PASSWORD}')).rejects.toThrow('not-found');
    await autoType.setItem(ITEM, '{TOTP}');
    await autoType.setItem(ITEM, '');
    expect(await autoType.getItem(ITEM)).toEqual({ sequence: DEFAULT_SEQUENCE, custom: false });
    await expect(fake('x11').run(ITEM)).rejects.toThrow();
  });
});
