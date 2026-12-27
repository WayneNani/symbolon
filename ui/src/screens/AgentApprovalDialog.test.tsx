import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AgentApproval } from '../backend/agent-types';
import { FakeAgents, sampleAgentRequest } from '../backend/fake-agents';
import { FakeBackend } from '../backend/fake';
import { expectAccessible, renderWithBackend } from '../test/helpers';
import { AGENT_POLL_MS, AgentApprovalDialog, AgentApprovalHost, AgentApprovalMount } from './AgentApprovalDialog';
import { ARM_MS } from '../lib/useArmed';

const NOW = Date.parse('2026-11-25T10:00:00Z');
const request = sampleAgentRequest(NOW);

afterEach(() => {
  vi.useRealTimers();
});

function renderDialog(fields: Partial<AgentApproval> = {}) {
  vi.useFakeTimers({ shouldAdvanceTime: true, now: NOW });
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
  const onAnswer = vi.fn();
  const onClose = vi.fn();
  render(
    <AgentApprovalDialog request={{ ...request, ...fields }} onAnswer={onAnswer} onClose={onClose} />,
  );
  return { user, onAnswer, onClose };
}

const button = (name: string) => screen.getByRole<HTMLButtonElement>('button', { name });

describe('AgentApprovalDialog', () => {
  it('shows the authenticated facts, the purpose as a claim, focuses "Ablehnen" and arms "Freigeben"', async () => {
    const { user, onAnswer } = renderDialog();
    const dialog = screen.getByRole('dialog', { name: 'Zugangsdaten für einen KI-Agenten freigeben?' });
    expect(within(dialog).getByText('claude-ci')).toBeTruthy();
    expect(within(dialog).getByText('Fingerabdruck B4NK-7Q2M-XW3C-9TJD-5ZPF-6HRA-8EGV')).toBeTruthy();
    expect(within(dialog).getByText('K7F3-QX9M')).toBeTruthy();
    expect(within(dialog).getByText(/Vergleiche ihn mit der Ausgabe des Agenten/)).toBeTruthy();
    expect(within(dialog).getByText('Forgejo token')).toBeTruthy();
    expect(within(dialog).getByText('api.forgejo.example.org')).toBeTruthy();
    expect(within(dialog).getByText(/wird vom Symbolon-Proxy eingesetzt/)).toBeTruthy();
    expect(within(dialog).getByText('5 min')).toBeTruthy();
    expect(within(dialog).getByText('GET, HEAD /api/v1/repos/*/issues/**')).toBeTruthy();
    expect(within(dialog).getByText('POST /api/v1/repos/me/x/issues/*/comments')).toBeTruthy();
    expect(within(dialog).queryByText(/nur ein Hinweis/)).toBeNull();
    expect(within(dialog).getByText('„Release-Tag v1.4.0 pushen“')).toBeTruthy();
    expect(within(dialog).getByText(/nicht geprüft/)).toBeTruthy();
    expect(document.activeElement).toBe(button('Ablehnen'));
    expect(button('Freigeben').disabled).toBe(true);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ARM_MS);
    });
    expect(button('Freigeben').disabled).toBe(false);
    await user.click(button('Freigeben'));
    expect(onAnswer).toHaveBeenCalledWith('approve');
    await expectAccessible();
  });

  it('warns about plain mode, names the field and shows a missing purpose', () => {
    renderDialog({ mode: 'plain', field: 'token', purpose: '', windowSeconds: 20 });
    expect(screen.getByText(/Klartext an den Agenten/)).toBeTruthy();
    expect(screen.getByText('Forgejo token (Feld token)')).toBeTruthy();
    expect(screen.getByText('keine')).toBeTruthy();
    expect(screen.getByText('1 min')).toBeTruthy();
    expect(screen.getByText(/nur ein Hinweis/)).toBeTruthy();
  });

  it.each([
    [3600, '1 h'],
    [5400, '90 min'],
    [43200, '12 h'],
  ])('shows a window of %i seconds as %s, with every destination', (windowSeconds, shown) => {
    renderDialog({ windowSeconds, destination: 'api.github.com, github.com' });
    expect(screen.getByText(shown)).toBeTruthy();
    expect(screen.getByText('api.github.com, github.com')).toBeTruthy();
  });

  it('says that a secret without rules allows every request, without a note in plain mode', () => {
    renderDialog({ mode: 'plain', allow: [] });
    expect(screen.getByText('alle Anfragen an jedes genannte Ziel')).toBeTruthy();
    expect(screen.queryByText(/nur ein Hinweis/)).toBeNull();
  });

  it('names the broker role and the broker for a short-lived token', () => {
    renderDialog({ secret: 'forgejo-ci', broker: 'b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5' });
    expect(screen.getByText('kurzlebiges Token der Rolle forgejo-ci von Broker b0c1d2e3')).toBeTruthy();
  });

  it('names role, host, broker and key fingerprint for an SSH certificate', async () => {
    renderDialog({
      secret: 'deploy-ssh',
      destination: 'web-01.example.org',
      broker: 'b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5',
      sshKey: 'SHA256:3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      allow: [],
    });
    expect(
      screen.getByText('SSH-Zertifikat über Broker-Rolle deploy-ssh für Host web-01.example.org (Broker b0c1d2e3)'),
    ).toBeTruthy();
    expect(screen.getByText('SHA256:3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')).toBeTruthy();
    expect(screen.getByText(/auf der Agentenseite erzeugt/)).toBeTruthy();
    expect(screen.getByText(/bleibt im SSH-Agenten des Symbolon-Proxy/)).toBeTruthy();
    expect(screen.getByText('SSH-Anmeldungen als Principals der Broker-Rolle')).toBeTruthy();
    expect(screen.getByText('nur an Hosts mit den Host-Schlüsseln der Rolle')).toBeTruthy();
    expect(screen.queryByText('alle Anfragen an jedes genannte Ziel')).toBeNull();
    await expectAccessible();
  });

  it('warns that a plain SSH key can be used anywhere', () => {
    renderDialog({ secret: 'deploy-ssh', broker: 'b0', sshKey: 'SHA256:x', mode: 'plain', allow: [] });
    expect(screen.getByText(/Schlüssel und Zertifikat an den Agenten/)).toBeTruthy();
    expect(screen.getByText(/nur ein Hinweis/)).toBeTruthy();
  });

  it('says that a TOTP code is released and its key stays on the device', async () => {
    renderDialog({ secret: 'PyPI login', mode: 'plain', allow: [], totp: true, windowSeconds: 120 });
    expect(
      screen.getByText('Einmalcode (TOTP) aus PyPI login – der TOTP-Schlüssel bleibt auf dem Gerät'),
    ).toBeTruthy();
    expect(screen.getByText(/den Code bis zum Ende seiner Periode/)).toBeTruthy();
    expect(screen.getByText('den Code für das Ziel (nur ein Hinweis)')).toBeTruthy();
    expect(screen.getByText('bis zum Ende der Code-Periode, höchstens 2 min')).toBeTruthy();
    expect(screen.queryByText('alle Anfragen an jedes genannte Ziel')).toBeNull();
    expect(screen.queryByText('2 min')).toBeNull();
    await expectAccessible();
  });

  it('denies with the button; Escape closes without deciding', async () => {
    const { user, onAnswer, onClose } = renderDialog();
    await user.click(button('Ablehnen'));
    expect(onAnswer).toHaveBeenLastCalledWith('deny');
    expect(onClose).not.toHaveBeenCalled();
    await user.keyboard('{Escape}');
    expect(onAnswer).toHaveBeenCalledTimes(1);
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

function renderHost(agents: FakeAgents) {
  render(
    <AgentApprovalHost agents={agents} />,
  );
}

// shown waits for the dialog and until it can be clicked: Radix blocks pointer events on the page as the dialog
// opens and lets them through to the dialog one render later; a click in between hits nothing (seen on a slow CI
// runner).
async function shown(): Promise<HTMLElement> {
  const dialog = await screen.findByRole('dialog');
  await waitFor(() => {
    expect(dialog.style.pointerEvents).toBe('auto');
  });
  return dialog;
}

describe('AgentApprovalHost', () => {
  it('keeps a request closed with Escape undecided and hidden, shows the next one and a swapped one anew', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, now: NOW });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
    const second = { ...request, id: 'b'.repeat(32), hash: 'b'.repeat(64), agent: 'second-agent' };
    const agents = new FakeAgents([request, second], () => false);
    renderHost(agents);
    expect((await shown()).textContent).toContain('claude-ci');
    await user.keyboard('{Escape}');
    expect((await shown()).textContent).toContain('second-agent');
    expect(agents.answers).toEqual([]);
    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    // Still listed, still closed: a poll shows nothing.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(AGENT_POLL_MS);
    });
    expect(screen.queryByRole('dialog')).toBeNull();
    // Another request under the first one's id (another hash) is a new question.
    agents.replace({ ...request, hash: 'c'.repeat(64), agent: 'swapped' });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(AGENT_POLL_MS);
    });
    expect((await shown()).textContent).toContain('swapped');
    expect(agents.answers).toEqual([]);
  });

  it('polls, shows the oldest request, passes the answer and moves on', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, now: NOW });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
    const agents = new FakeAgents([], () => false);
    renderHost(agents);
    expect(screen.queryByRole('dialog')).toBeNull();
    agents.push(request);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(AGENT_POLL_MS);
    });
    await shown();
    await user.click(button('Ablehnen'));
    expect(agents.answers).toEqual([{ id: request.id, hash: request.hash, decision: 'deny' }]);
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('answers with the hash of the request shown: another one under the same id is not decided, then shown', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, now: NOW });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
    const agents = new FakeAgents([request], () => false);
    renderHost(agents);
    await shown();
    screen.getByText('Forgejo token');
    agents.replace({ ...request, hash: 'ff'.repeat(32), secret: 'Deploy key', mode: 'plain', windowSeconds: 3600 });
    await user.click(button('Ablehnen'));
    expect(agents.answers).toEqual([]);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(AGENT_POLL_MS);
    });
    await screen.findByText('Deploy key');
  });

  it('hides the dialog when the backend fails (locked) and ignores a failed answer', async () => {
    let locked = false;
    const agents = new FakeAgents([request], () => locked);
    renderHost(agents);
    await shown();
    locked = true;
    await userEvent.click(button('Ablehnen'));
    expect(agents.answers).toEqual([]);
  });

  it('shows nothing while the backend refuses (locked)', async () => {
    const agents = new FakeAgents([request], () => true);
    const spy = vi.spyOn(agents, 'getRequests');
    renderHost(agents);
    await waitFor(() => {
      expect(spy).toHaveBeenCalled();
    });
    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('stops polling when unmounted', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, now: NOW });
    const agents = new FakeAgents([], () => false);
    const spy = vi.spyOn(agents, 'getRequests');
    const { unmount } = render(
      <AgentApprovalHost agents={agents} />,
    );
    unmount();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3 * AGENT_POLL_MS);
    });
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it('starts the next poll only after the answer to the previous one, also after an error', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, now: NOW });
    const settle: { resolve: (v: AgentApproval[]) => void; reject: (e: unknown) => void }[] = [];
    const getRequests = vi.fn(
      () =>
        new Promise<AgentApproval[]>((resolve, reject) => {
          settle.push({ resolve, reject });
        }),
    );
    render(
      <AgentApprovalHost agents={{ getRequests, answer: vi.fn() }} />,
    );
    const wait = (ms: number) =>
      act(async () => {
        await vi.advanceTimersByTimeAsync(ms);
      });
    await wait(10 * AGENT_POLL_MS);
    expect(getRequests).toHaveBeenCalledTimes(1);
    settle[0]?.resolve([]);
    await wait(AGENT_POLL_MS);
    expect(getRequests).toHaveBeenCalledTimes(2);
    await wait(10 * AGENT_POLL_MS);
    expect(getRequests).toHaveBeenCalledTimes(2);
    settle[1]?.reject(new Error('unavailable'));
    await wait(AGENT_POLL_MS);
    expect(getRequests).toHaveBeenCalledTimes(3);
  });

  it('drops a late answer of the backend after unmounting', async () => {
    let resolve: (v: AgentApproval[]) => void = () => undefined;
    let reject: (e: unknown) => void = () => undefined;
    const agents = { getRequests: vi.fn(), answer: vi.fn() };
    agents.getRequests
      .mockReturnValueOnce(new Promise<AgentApproval[]>((r) => (resolve = r)))
      .mockReturnValueOnce(new Promise<AgentApproval[]>((_, j) => (reject = j)));
    const first = render(
      <AgentApprovalHost agents={agents} />,
    );
    first.unmount();
    resolve([request]);
    const second = render(
      <AgentApprovalHost agents={agents} />,
    );
    second.unmount();
    reject(new Error('x'));
    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});

describe('AgentApprovalMount', () => {
  it('renders nothing without agent approvals and the host with them', async () => {
    const { unmount } = renderWithBackend(<AgentApprovalMount />, new FakeBackend({ locked: false, agents: false }));
    expect(screen.queryByRole('dialog')).toBeNull();
    unmount();
    renderWithBackend(<AgentApprovalMount />, new FakeBackend({ locked: false, agents: [request] }));
    await shown();
  });
});
