import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { App } from '../App';
import { FakeBackend } from '../backend/fake';
import type { FakeSecurityKey } from '../backend/fake-securitykey';
import { FAKE_KEY_PIN } from '../backend/fake-securitykey';
import { BackendError } from '../backend/types';
import { expectAccessible, renderApp, renderWithBackend } from '../test/helpers';
import { SecurityKeyCard, SecurityKeySection } from './SecurityKeyCard';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const card = () => within(screen.getByRole('region', { name: 'Sicherheitsschlüssel' }));

describe('LockScreen with a security key (spec/07 KS-10)', () => {
  it('unlocks with the key: no PIN first, then the PIN the key asks for, a wrong PIN asks again', async () => {
    const backend = new FakeBackend({ securityKey: 'enrolled' });
    const user = userEvent.setup();
    render(<App backend={backend} />);
    const button = await screen.findByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' });
    expect(screen.getByRole('button', { name: 'Mit Systemanmeldung entsperren' })).toBeTruthy();
    await user.click(button);
    const pin = await screen.findByLabelText('PIN des Sicherheitsschlüssels');
    expect(document.activeElement).toBe(pin);
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Weiter' }).disabled).toBe(true);
    await expectAccessible();
    await user.type(pin, '0000');
    await user.click(screen.getByRole('button', { name: 'Weiter' }));
    expect((await screen.findByRole('alert')).textContent).toContain('Die PIN stimmt nicht');
    expect(screen.getByLabelText<HTMLInputElement>('PIN des Sicherheitsschlüssels').value).toBe('');
    await user.type(screen.getByLabelText('PIN des Sicherheitsschlüssels'), FAKE_KEY_PIN);
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
  });

  it('reports a missing key and offers no key without an enrolment', async () => {
    const backend = new FakeBackend({ securityKey: 'enrolled' });
    const user = userEvent.setup();
    render(<App backend={backend} />);
    const button = await screen.findByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' });
    (backend.securityKey as FakeSecurityKey).fail = 'security-key';
    await user.click(button);
    expect((await screen.findByRole('alert')).textContent).toContain('Kein passender Sicherheitsschlüssel');
    expect(screen.getByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' })).toBeTruthy();
  });

  it('shows no key button when none is enrolled or the host has none', async () => {
    render(<App backend={new FakeBackend({ securityKey: 'available' })} />);
    await screen.findByRole('button', { name: 'Mit Systemanmeldung entsperren' });
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'Mit Sicherheitsschlüssel entsperren' })).toBeNull();
    });
  });
});

describe('SecurityKeyCard (spec/07 KS-9, KS-11)', () => {
  async function openSettings(securityKey: 'available' | 'enrolled') {
    const app = await renderApp({ securityKey });
    await app.user.click(nav().getByRole('button', { name: 'Einstellungen' }));
    await screen.findByRole('heading', { name: 'Sicherheitsschlüssel' });
    return { ...app, key: app.backend.securityKey as FakeSecurityKey };
  }

  it('enrols the key with its PIN and removes it again', async () => {
    const { user, key } = await openSettings('available');
    await user.click(card().getByRole('button', { name: 'Angeschlossenen Schlüssel einrichten' }));
    await user.type(await card().findByLabelText('PIN des Sicherheitsschlüssels'), FAKE_KEY_PIN);
    await expectAccessible();
    await user.click(card().getByRole('button', { name: 'Weiter' }));
    expect(await card().findByText('Ein Sicherheitsschlüssel entsperrt dieses Gerät.')).toBeTruthy();
    expect(screen.getAllByText('Sicherheitsschlüssel eingerichtet').length).toBeGreaterThan(0);
    expect((await key.getSecurityKey()).enrolled).toBe(true);
    await user.click(card().getByRole('button', { name: 'Entfernen' }));
    expect(await card().findByRole('button', { name: 'Angeschlossenen Schlüssel einrichten' })).toBeTruthy();
    expect((await key.getSecurityKey()).enrolled).toBe(false);
  });

  it('shows failures of enrolment and removal', async () => {
    const { user, key } = await openSettings('enrolled');
    const backend = new FakeBackend({ locked: true, securityKey: 'enrolled' });
    await expect((backend.securityKey as FakeSecurityKey).removeSecurityKey()).rejects.toThrow(BackendError);
    await expect((backend.securityKey as FakeSecurityKey).enrollSecurityKey(FAKE_KEY_PIN)).rejects.toThrow(BackendError);
    const none = new FakeBackend({ locked: true, securityKey: 'available' });
    await expect((none.securityKey as FakeSecurityKey).unlockWithSecurityKey(FAKE_KEY_PIN)).rejects.toThrow(BackendError);
    key.removeSecurityKey = () => Promise.reject(new BackendError('unavailable'));
    await user.click(card().getByRole('button', { name: 'Entfernen' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
  });

  it('shows nothing without security keys, a load failure with a retry', async () => {
    const empty = renderWithBackend(<SecurityKeySection />, new FakeBackend({ locked: false }));
    expect(empty.container.textContent).toBe('');
    empty.unmount();
    const backend = new FakeBackend({ locked: false, securityKey: 'available' });
    const key = backend.securityKey as FakeSecurityKey;
    let calls = 0;
    const original = key.getSecurityKey.bind(key);
    key.getSecurityKey = () => {
      calls++;
      return calls === 1 ? Promise.reject(new BackendError('unavailable')) : original();
    };
    const user = userEvent.setup();
    renderWithBackend(<SecurityKeyCard securityKey={key} />, backend);
    await user.click(await screen.findByRole('button', { name: /erneut/i }));
    expect(await screen.findByRole('button', { name: 'Angeschlossenen Schlüssel einrichten' })).toBeTruthy();
    const unavailable = new FakeBackend({ locked: false, securityKey: 'available' });
    const k2 = unavailable.securityKey as FakeSecurityKey;
    k2.getSecurityKey = () => Promise.resolve({ available: false, enrolled: false });
    const r = renderWithBackend(<SecurityKeyCard securityKey={k2} />, unavailable);
    await waitFor(() => {
      expect(r.container.textContent).toBe('');
    });
  });
});
