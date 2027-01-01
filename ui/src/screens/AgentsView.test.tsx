import { cleanup, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { FakeBackend } from '../backend/fake';
import type { FakeAgents } from '../backend/fake-agents';
import { BackendError } from '../backend/types';
import { expectAccessible, renderApp, renderWithBackend } from '../test/helpers';
import { AgentsSection } from './AgentsView';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const view = () => within(screen.getByRole('region', { name: 'KI-Agenten' }));
const card = (name: string) => within(view().getByText(name).closest('li')!);

async function openView() {
  const app = await renderApp();
  await app.user.click(nav().getByRole('button', { name: 'KI-Agenten' }));
  await view().findByText('claude-ci');
  return { ...app, agents: app.backend.agents as FakeAgents };
}

describe('AgentsView (spec/23 AG-5)', () => {
  it('shows what each agent may ask for', async () => {
    await openView();
    const ci = card('claude-ci');
    expect(ci.getByText('Aktiv')).toBeTruthy();
    expect(ci.getByText(/Tresor Persönlich · gültig bis/)).toBeTruthy();
    expect(ci.getByText('Fingerabdruck B4NK-7Q2M-XW3C-9TJD-5ZPF-6HRA-8EGV')).toBeTruthy();
    expect(ci.getAllByText('Agent sieht den Wert')).toHaveLength(1);
    expect(ci.getByText('höchstens 12 h je Freigabe')).toBeTruthy();
    const old = card('alter-laptop');
    expect(old.getByText('Widerrufen')).toBeTruthy();
    expect(old.getByText('Eintrag für „npm“ fehlt')).toBeTruthy();
    expect(old.getByText('höchstens 5 min je Freigabe')).toBeTruthy();
    await expectAccessible();
  });

  it('revokes an agent after a confirmation that names the values it knows', async () => {
    const { user, agents } = await openView();
    const revoke = () => view().getByRole('button', { name: 'claude-ci widerrufen' });
    await user.click(revoke());
    let dialog = within(await screen.findByRole('dialog', { name: '„claude-ci“ widerrufen?' }));
    expect(dialog.getByText(/Ändere sie dort, wo sie gelten: Datenbank$/)).toBeTruthy();
    await expectAccessible();
    await user.click(dialog.getByRole('button', { name: 'Abbrechen' }));
    expect(await agents.list()).toHaveLength(2);
    await user.click(revoke());
    dialog = within(await screen.findByRole('dialog'));
    await user.click(dialog.getByRole('button', { name: 'Widerrufen' }));
    expect(await screen.findByText('„claude-ci“ ist widerrufen')).toBeTruthy();
    await waitFor(() => {
      expect(view().queryByText('claude-ci')).toBeNull();
    });
  });

  it('puts the record of a revoked agent into the trash and then shows the empty state', async () => {
    const { user, agents } = await openView();
    await agents.revoke('agent-ci');
    await user.click(view().getByRole('button', { name: 'Eintrag von alter-laptop entfernen' }));
    expect(await screen.findByText('Eintrag von „alter-laptop“ ist im Papierkorb')).toBeTruthy();
    expect(await view().findByText('Kein Agent eingerichtet')).toBeTruthy();
  });

  it('shows the state the server has now after a failure', async () => {
    const { user, agents } = await openView();
    vi.spyOn(agents, 'revoke').mockRejectedValueOnce(new BackendError('unavailable'));
    const [, old] = await agents.list();
    vi.spyOn(agents, 'list').mockResolvedValue([{ ...old!, name: 'inzwischen umbenannt' }]);
    await user.click(view().getByRole('button', { name: 'Eintrag von alter-laptop entfernen' }));
    expect(await view().findByText('inzwischen umbenannt')).toBeTruthy();
    expect(screen.getByText(/nicht erreichbar/)).toBeTruthy();
  });

  it('is left out where the host has no agents', async () => {
    await renderApp({ agents: false });
    expect(nav().queryByRole('button', { name: 'KI-Agenten' })).toBeNull();
    cleanup();
    const { container } = renderWithBackend(<AgentsSection onOpenItem={vi.fn()} onChanged={vi.fn()} />, new FakeBackend({ agents: false }));
    expect(container.textContent).toBe('');
  });
});
