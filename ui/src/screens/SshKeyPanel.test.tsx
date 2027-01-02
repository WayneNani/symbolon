import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { FakeBackend } from '../backend/fake';
import type { FakeSsh } from '../backend/fake-ssh';
import { createI18n, de } from '../i18n';
import { expectAccessible, renderWithBackend } from '../test/helpers';
import { ItemDetailView } from './ItemDetail';
import { lifetimeText, SshKeyPanel } from './SshKeyPanel';

const KEY = 'deploy-key';

function renderKey(prepare: (backend: FakeBackend, ssh: FakeSsh) => void = () => undefined, options = {}) {
  const backend = new FakeBackend({ locked: false, ...options });
  if (backend.ssh !== undefined) {
    prepare(backend, backend.ssh);
  }
  const result = renderWithBackend(
    <main>
      <ItemDetailView itemId={KEY} vaults={[]} onEdit={() => undefined} onChanged={() => undefined} onTrashed={() => undefined} onTag={() => undefined} onPlace={() => undefined} onTransfer={() => undefined} />
    </main>,
    backend,
  );
  return { ...result, ssh: backend.ssh as FakeSsh, user: userEvent.setup() };
}

const section = () => within(screen.getByRole('region', { name: 'SSH-Agent' }));
const toast = () => screen.getAllByRole('status').at(-1)?.textContent;
const select = (name: string) => section().getByRole<HTMLSelectElement>('combobox', { name });

describe('SshKeyPanel', () => {
  it('shows the fingerprint, copies the public key and loads the key', async () => {
    const { ssh, user } = renderKey();
    await screen.findByText('Nicht geladen · Jede Nutzung wird bestätigt.');
    const info = await ssh.getKey(KEY);
    expect(section().getByText(info.fingerprint)).toBeTruthy();
    expect(section().getByText('ssh-ed25519')).toBeTruthy();
    expect(select('Lebensdauer').disabled).toBe(true);
    await expectAccessible();

    await user.click(section().getByRole('button', { name: 'Öffentlichen Schlüssel kopieren' }));
    await waitFor(() => {
      expect(toast()).toBe('Öffentlicher Schlüssel kopiert · wird in 30 s aus der Zwischenablage gelöscht');
    });
    expect(ssh.copied).toHaveLength(1);

    await user.selectOptions(select('In den Agenten laden'), 'always');
    await screen.findByText('Im Agenten geladen · Jede Nutzung wird bestätigt.');
    expect(toast()).toBe('Einstellung gespeichert');
    await user.selectOptions(select('Lebensdauer'), '60');
    await waitFor(() => {
      expect(select('Lebensdauer').value).toBe('60');
    });
    await user.click(section().getByRole('checkbox', { name: /Bei Bedarf entsperren/ }));
    await waitFor(() => {
      expect(section().getByRole<HTMLInputElement>('checkbox').checked).toBe(true);
    });
    expect(await ssh.getKey(KEY)).toMatchObject({ load: 'always', lifetimeMinutes: 60, onDemand: true });
    await expectAccessible();

    await user.selectOptions(select('In den Agenten laden'), 'once');
    await waitFor(() => {
      expect(section().queryByRole('checkbox')).toBeNull();
    });
    expect(await ssh.getKey(KEY)).toMatchObject({ load: 'once', lifetimeMinutes: 60, onDemand: false });
  });

  it('reports failures, problems, a switched-off agent and an app without an agent', async () => {
    const { ssh, user, unmount } = renderKey((_, ssh) => {
      ssh.setFailure('setKey', 'invalid');
      ssh.setFailure('copyPublicKey', 'locked');
      void ssh.setAgentEnabled(false);
      ssh.keyProblems.set(KEY, 'key-changed');
    });
    expect(await screen.findByText(/hat sich geändert/)).toBeTruthy();
    expect(section().getByText(/ausgeschaltet/)).toBeTruthy();
    await user.selectOptions(select('In den Agenten laden'), 'always');
    await waitFor(() => {
      expect(toast()).toBe('Die Eingaben sind unvollständig oder ungültig.');
    });
    await user.click(section().getByRole('button', { name: 'Öffentlichen Schlüssel kopieren' }));
    await waitFor(() => {
      expect(toast()).toBe('Symbolon ist gesperrt.');
    });
    expect(ssh.copied).toHaveLength(0);
    unmount();

    renderKey((_, ssh) => {
      ssh.keyProblems.set(KEY, 'invalid');
    });
    expect(await screen.findByText(/keinen ladbaren Schlüssel/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Öffentlichen Schlüssel kopieren' })).toBeNull();
  });

  it('sets up signed Git commits', async () => {
    const { ssh, user } = renderKey();
    await user.click(await screen.findByRole('button', { name: 'Git-Commits signieren …' }));
    let dialog = within(await screen.findByRole('dialog', { name: 'Git-Commits signieren' }));
    expect(dialog.getByText(/user\.signingKey "key::ssh-ed25519 /)).toBeTruthy();
    await expectAccessible();
    await user.click(dialog.getByRole('button', { name: 'Abbrechen' }));
    expect(ssh.copied).toEqual([]);
    await user.click(screen.getByRole('button', { name: 'Git-Commits signieren …' }));
    dialog = within(await screen.findByRole('dialog', { name: 'Git-Commits signieren' }));
    ssh.setFailure('setUpGitSigning', 'changed'); // another key by now: the panel loads it
    await user.click(dialog.getByRole('button', { name: 'Erlauben und kopieren' }));
    expect(await screen.findByText(/^Währenddessen hat sich etwas geändert/)).toBeTruthy();
    ssh.setFailure('setUpGitSigning', null);
    dialog = within(await screen.findByRole('dialog', { name: 'Git-Commits signieren' }));
    await user.click(dialog.getByRole('button', { name: 'Erlauben und kopieren' }));
    expect(await section().findByText('Darf auf diesem Computer Git-Commits signieren.')).toBeTruthy();
    expect(ssh.copied).toEqual([(await ssh.getKey(KEY)).gitSetup]);
  });

  it('saves the private key after a question', async () => {
    const { ssh, user } = renderKey();
    const save = async () => {
      await user.click(await screen.findByRole('button', { name: 'Als Datei speichern …' }));
      const dialog = within(await screen.findByRole('dialog', { name: 'Privaten Schlüssel speichern?' }));
      await expectAccessible();
      await user.click(dialog.getByRole('button', { name: 'Speichern unter …' }));
    };
    ssh.saves = false;
    await save();
    expect(screen.queryByText('Der private Schlüssel ist gespeichert.')).toBeNull();
    ssh.saves = true;
    await user.click(await screen.findByRole('button', { name: 'Als Datei speichern …' }));
    await user.click(await screen.findByRole('button', { name: 'Abbrechen' }));
    await save();
    expect(await screen.findByText('Der private Schlüssel ist gespeichert.')).toBeTruthy();
    expect(ssh.savedKeys).toEqual([KEY]);
  });

  it('says when the app runs no agent and shows an error with retry', async () => {
    const first = renderKey((_, ssh) => {
      ssh.available = false;
    });
    expect(await screen.findByText('Diese App betreibt auf diesem System keinen SSH-Agenten.')).toBeTruthy();
    expect(screen.queryByRole('combobox')).toBeNull();
    first.unmount();

    const { ssh, user } = renderKey((_, ssh) => {
      ssh.setFailure('getKey', 'unavailable');
    });
    const retry = await screen.findByRole('button', { name: 'Erneut versuchen' });
    ssh.setFailure('getKey', null);
    await user.click(retry);
    expect(await screen.findByText(/Nicht geladen/)).toBeTruthy();
  });

  it('is absent for other items and without an agent', async () => {
    renderKey(() => undefined, { ssh: false });
    await screen.findByRole('heading', { name: 'SSH deploy-key' });
    expect(screen.queryByRole('region', { name: 'SSH-Agent' })).toBeNull();
  });

  it('keeps an unusual lifetime selectable', async () => {
    const backend = new FakeBackend({ locked: false });
    const ssh = backend.ssh as FakeSsh;
    await ssh.setKey(KEY, { load: 'always', lifetimeMinutes: 90, onDemand: false });
    renderWithBackend(<SshKeyPanel ssh={ssh} itemId={KEY} />, backend);
    await waitFor(() => {
      expect(select('Lebensdauer').value).toBe('90');
    });
    expect(within(select('Lebensdauer')).getByRole('option', { name: '90 Minuten' })).toBeTruthy();
  });
});

describe('lifetimeText', () => {
  it('names hours and minutes', () => {
    const { t, tp } = createI18n(de);
    expect([0, 15, 60, 240, 90].map((m) => lifetimeText(m, t, tp))).toEqual([
      'Bis zum Sperren',
      '15 Minuten',
      '1 Stunde',
      '4 Stunden',
      '90 Minuten',
    ]);
  });
});
