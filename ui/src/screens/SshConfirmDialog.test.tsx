import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { FakeSsh } from '../backend/fake-ssh';
import type { SshConfirmation } from '../backend/ssh-types';
import { expectAccessible, renderApp } from '../test/helpers';
import { ARM_MS } from '../lib/useArmed';
import { SshConfirmDialog } from './SshConfirmDialog';

const NOW = Date.parse('2026-11-23T10:00:00Z');

const confirmation: SshConfirmation = {
  id: '7',
  title: 'SSH deploy-key',
  comment: 'deploy@web-01',
  fingerprint: 'SHA256:abc',
  kind: 'login',
  user: 'git',
  namespace: '',
  destination: 'SHA256:host',
  forwarded: false,
  unbound: false,
  program: '/usr/bin/ssh',
  expiresAt: new Date(NOW + 30_000).toISOString(),
};

afterEach(() => {
  vi.useRealTimers();
});

function renderDialog(fields: Partial<SshConfirmation> = {}) {
  vi.useFakeTimers({ shouldAdvanceTime: true, now: NOW });
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
  const onAnswer = vi.fn();
  render(<SshConfirmDialog confirmation={{ ...confirmation, ...fields }} onAnswer={onAnswer} />);
  return { user, onAnswer };
}

const button = (name: string) => screen.getByRole<HTMLButtonElement>('button', { name });

describe('SshConfirmDialog', () => {
  it('shows what the agent parsed, focuses "Ablehnen" and arms the allow buttons after a moment', async () => {
    const { user, onAnswer } = renderDialog();
    const dialog = screen.getByRole('dialog', { name: 'SSH-Schlüssel verwenden?' });
    expect(within(dialog).getByText('SSH deploy-key · deploy@web-01')).toBeTruthy();
    expect(within(dialog).getByText('SHA256:abc')).toBeTruthy();
    expect(within(dialog).getByText('Anmeldung als git')).toBeTruthy();
    expect(within(dialog).getByText('SHA256:host')).toBeTruthy();
    expect(within(dialog).getByText('/usr/bin/ssh')).toBeTruthy();
    expect(within(dialog).getByText('Wird in 30 s abgelehnt')).toBeTruthy();
    expect(document.activeElement).toBe(button('Ablehnen'));
    expect(button('Einmal erlauben').disabled).toBe(true);
    expect(button('10 Minuten erlauben').disabled).toBe(true);
    await expectAccessible();
    // Enter right away hits "Ablehnen", never an allow button.
    act(() => {
      vi.advanceTimersByTime(ARM_MS);
    });
    expect(button('Einmal erlauben').disabled).toBe(false);
    expect(within(dialog).getByText('Wird in 29 s abgelehnt')).toBeTruthy();
    await user.click(button('Einmal erlauben'));
    expect(onAnswer).toHaveBeenCalledWith('once');
  });

  it('allows for ten minutes or denies', async () => {
    const { user, onAnswer } = renderDialog();
    act(() => {
      vi.advanceTimersByTime(ARM_MS);
    });
    await user.click(button('10 Minuten erlauben'));
    await user.click(button('Ablehnen'));
    await user.keyboard('{Escape}');
    expect(onAnswer.mock.calls).toEqual([['ten-minutes'], ['deny'], ['deny']]);
  });

  it('offers no cache for an unbound login', () => {
    renderDialog({ unbound: true, destination: '' });
    expect(within(screen.getByRole('dialog')).getByText(/nicht gebunden/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: '10 Minuten erlauben' })).toBeNull();
    expect(button('Einmal erlauben')).toBeTruthy();
  });

  it('offers the cache for an unbound signature', () => {
    renderDialog({ kind: 'signature', namespace: 'git', unbound: true, destination: '' });
    expect(button('10 Minuten erlauben')).toBeTruthy();
  });

  it('warns about unbound and forwarded requests and offers no cache for forwarded ones', async () => {
    renderDialog({ kind: 'signature', namespace: 'git', unbound: true, forwarded: true, destination: '', program: '', title: '' });
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByText('deploy@web-01')).toBeTruthy();
    expect(within(dialog).getByText('Signatur, Namensraum git')).toBeTruthy();
    expect(within(dialog).getAllByText('unbekannt')).toHaveLength(2);
    expect(within(dialog).getByText(/nicht gebunden/)).toBeTruthy();
    expect(within(dialog).getByText(/weitergeleitet/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: '10 Minuten erlauben' })).toBeNull();
    act(() => {
      vi.advanceTimersByTime(40_000);
    });
    expect(within(dialog).getByText('Wird in 0 s abgelehnt')).toBeTruthy();
    await expectAccessible();
  });
});

describe('SshConfirmHost', () => {
  it('shows the dialog of a request in the app, passes the answer and closes', async () => {
    const { backend, user } = await renderApp({ now: () => Date.now() });
    const ssh = backend.ssh as FakeSsh;
    let answer: Promise<string> = Promise.resolve('');
    act(() => {
      answer = ssh.request();
    });
    const dialog = await screen.findByRole('dialog', { name: 'SSH-Schlüssel verwenden?' });
    await waitFor(
      () => {
        expect(within(dialog).getByRole<HTMLButtonElement>('button', { name: 'Einmal erlauben' }).disabled).toBe(false);
      },
      { timeout: ARM_MS + 1000 },
    );
    await user.click(within(dialog).getByRole('button', { name: 'Einmal erlauben' }));
    expect(await answer).toBe('once');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    // A dialog that ran out closes; one that the backend no longer takes says so.
    act(() => {
      answer = ssh.request();
    });
    await screen.findByRole('dialog');
    act(() => {
      ssh.expire();
    });
    expect(await answer).toBe('deny');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    act(() => {
      answer = ssh.request();
    });
    await screen.findByRole('dialog');
    ssh.setFailure('answerConfirmation', 'not-found');
    await user.click(screen.getByRole('button', { name: 'Ablehnen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(await screen.findByText('Das hat nicht geklappt. Die SSH-Anfrage ist vielleicht schon abgelaufen.')).toBeTruthy();
    ssh.setFailure('answerConfirmation', null);
    ssh.expire();
    // The backend refuses to report a dialog: nothing is shown.
    ssh.setFailure('getConfirmation', 'locked');
    await act(async () => {
      answer = ssh.request();
      await Promise.resolve();
    });
    expect(screen.queryByRole('dialog')).toBeNull();
    ssh.expire();
    expect(await answer).toBe('deny');
  });

  it('keeps a request that ended until the user closes it, and only then shows the next one', async () => {
    const { backend, user } = await renderApp({ now: () => Date.now() });
    const ssh = backend.ssh as FakeSsh;
    const answer = vi.spyOn(ssh, 'answerConfirmation');
    act(() => {
      void ssh.request();
    });
    await screen.findByRole('dialog');
    await waitFor(
      () => {
        expect(button('Einmal erlauben').disabled).toBe(false);
      },
      { timeout: ARM_MS + 1000 },
    );
    act(() => {
      ssh.expire();
      void ssh.request({ title: 'SSH backup' });
    });
    expect((await screen.findByRole('alert')).textContent).toBe('Diese Frage ist nicht mehr offen. Nach „Schließen“ kommt die nächste.');
    expect(screen.getByRole('dialog').textContent).toContain('SSH deploy-key');
    expect(screen.queryByText(/abgelehnt/)).toBeNull();
    expect(button('Einmal erlauben').disabled).toBe(true);
    expect(button('10 Minuten erlauben').disabled).toBe(true);
    await expectAccessible();
    await user.click(button('Schließen'));
    expect(screen.getByRole('dialog').textContent).toContain('SSH backup');
    expect(screen.queryByRole('alert')).toBeNull();
    expect(button('Einmal erlauben').disabled).toBe(true);
    expect(answer).not.toHaveBeenCalled();
    ssh.expire();
  });

  it('shows a request that was there before the app was unlocked', async () => {
    const { backend } = await renderApp({ now: () => Date.now() }, (b) => {
      void (b.ssh as FakeSsh).request();
    });
    expect(await screen.findByRole('dialog', { name: 'SSH-Schlüssel verwenden?' })).toBeTruthy();
    (backend.ssh as FakeSsh).expire();
  });

  it('closes an open dialog when the backend no longer reports it', async () => {
    const { backend } = await renderApp({ now: () => Date.now() });
    const ssh = backend.ssh as FakeSsh;
    act(() => {
      void ssh.request();
    });
    await screen.findByRole('dialog');
    ssh.setFailure('getConfirmation', 'locked');
    act(() => {
      ssh.expire();
    });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('is absent without an SSH agent and stops listening when unmounted', async () => {
    const { backend, unmount } = await renderApp({ ssh: false });
    expect(backend.ssh).toBeUndefined();
    unmount();
    const app = await renderApp();
    const ssh = app.backend.ssh as FakeSsh;
    app.unmount();
    act(() => {
      void ssh.request();
    });
    expect(screen.queryByRole('dialog')).toBeNull();
    ssh.expire();
  });
});
