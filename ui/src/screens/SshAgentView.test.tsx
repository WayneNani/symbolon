import { act, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { FakeBackend } from '../backend/fake';
import { FAKE_SOCKET, type FakeSsh } from '../backend/fake-ssh';
import { expectAccessible, renderApp, renderWithBackend } from '../test/helpers';
import { SshAgentSection } from './SshAgentView';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const view = () => within(screen.getByRole('region', { name: 'SSH-Agent' }));

async function openAgent(...args: Parameters<typeof renderApp>) {
  const app = await renderApp(...args);
  await app.user.click(nav().getByRole('button', { name: 'SSH-Agent' }));
  await screen.findByRole('heading', { name: 'SSH-Agent', level: 2 });
  return { ...app, ssh: app.backend.ssh as FakeSsh };
}

describe('SshAgentView', () => {
  it('shows the agent, the ~/.ssh/config hint and an empty log', async () => {
    await openAgent();
    expect(await view().findByText('Bereit · startet, sobald ein Schlüssel geladen ist')).toBeTruthy();
    expect(view().getByRole<HTMLInputElement>('switch', { name: 'SSH-Agent eingeschaltet' }).checked).toBe(true);
    expect(view().getByText(`Host example.org IdentityAgent ${FAKE_SOCKET}`, { normalizer: (s) => s.replace(/\s+/g, ' ') })).toBeTruthy();
    expect(view().getByText(`export SSH_AUTH_SOCK=${FAKE_SOCKET}`)).toBeTruthy();
    expect(view().getByText(/Unter X11/)).toBeTruthy();
    expect(view().getByText('Noch keine Signaturanfragen.')).toBeTruthy();
    await expectAccessible();
  });

  it('names the X11 limit only on Linux', async () => {
    await openAgent({ info: { platform: 'mac' } });
    await view().findByText(/Bereit/);
    expect(view().queryByText(/Unter X11/)).toBeNull();
  });

  it('switches the agent and lists the signature log', async () => {
    const { user, ssh } = await openAgent({}, (backend) => {
      const fake = backend.ssh as FakeSsh;
      void fake.setKey('deploy-key', { load: 'always', lifetimeMinutes: 0, onDemand: false });
    });
    expect(await view().findByText('Läuft · 1 Schlüssel geladen')).toBeTruthy();
    await user.click(view().getByRole('switch'));
    expect(await view().findByText('Ausgeschaltet')).toBeTruthy();
    await user.click(view().getByRole('switch'));
    await view().findByText('Läuft · 1 Schlüssel geladen');

    // Three requests: allowed, denied, a signature of a key without a title and without a program.
    for (const [fields, decision] of [
      [{}, 'once'],
      [{ kind: 'signature', namespace: 'git', title: '', program: '' }, 'deny'],
      [{ kind: 'login', user: 'deploy' }, 'once'],
    ] as const) {
      act(() => {
        void ssh.request(fields);
      });
      const id = (await ssh.getConfirmation())?.id ?? '';
      await act(() => ssh.answerConfirmation(id, decision));
    }
    // Reload the view (another view and back).
    await user.click(nav().getByRole('button', { name: /^Papierkorb/ }));
    await user.click(nav().getByRole('button', { name: 'SSH-Agent' }));
    const rows = await waitFor(() => {
      const table = view().getByRole('table');
      return within(table).getAllByRole('row');
    });
    expect(rows).toHaveLength(4);
    expect(rows[1]?.textContent).toContain('Anmeldung als deploy');
    expect(rows[2]?.textContent).toContain('Signatur, Namensraum git');
    expect(rows[2]?.textContent).toContain('unbekannt');
    expect(rows[2]?.textContent).toContain('abgelehnt (not confirmed)');
    expect(rows[3]?.textContent).toContain('SSH deploy-key');
    expect(rows[3]?.textContent).toContain('erlaubt');
    await expectAccessible();
  });

  it('shows problems, an unknown kind, an app without an agent and failures', async () => {
    const { user, ssh, unmount } = await openAgent({}, (backend) => {
      const fake = backend.ssh as FakeSsh;
      fake.problem = 'busy';
      fake.setFailure('setAgentEnabled', 'locked');
    });
    expect((await view().findByRole('alert')).textContent).toMatch(/anderer Agent/);
    await user.click(view().getByRole('switch'));
    await waitFor(() => {
      expect(screen.getAllByRole('status').at(-1)?.textContent).toBe('Symbolon ist gesperrt.');
    });
    act(() => {
      void ssh.request({ kind: 'unknown' as 'login' });
    });
    ssh.expire();
    unmount();

    const second = await openAgent({}, (backend) => {
      (backend.ssh as FakeSsh).available = false;
    });
    expect(await screen.findByText(/kein XDG_RUNTIME_DIR/)).toBeTruthy();
    second.unmount();

    const third = await openAgent({}, (backend) => {
      (backend.ssh as FakeSsh).setFailure('getLog', 'integrity');
    });
    const retry = await screen.findByRole('button', { name: 'Erneut versuchen' });
    third.ssh.setFailure('getLog', null);
    await third.user.click(retry);
    expect(await screen.findByText('Noch keine Signaturanfragen.')).toBeTruthy();
  });

  it('is not offered without an SSH agent', async () => {
    await renderApp({ ssh: false });
    expect(nav().queryByRole('button', { name: 'SSH-Agent' })).toBeNull();
    const { container } = renderWithBackend(<SshAgentSection />, new FakeBackend({ locked: false, ssh: false }));
    expect(container.textContent).toBe('');
  });
});
