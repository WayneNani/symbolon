import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { FakeAgents, sampleBroker } from '../backend/fake-agents';
import { BackendError } from '../backend/types';
import { expectAccessible, renderApp } from '../test/helpers';

const dialog = async (name: string) => within(await screen.findByRole('dialog', { name }));
const view = () => within(screen.getByRole('region', { name: 'Broker' }));
const REMOVE = 'Broker für Broker entfernen';

async function openView(prepare: (agents: FakeAgents) => void = () => undefined) {
  const app = await renderApp({}, (backend) => {
    prepare(backend.agents as FakeAgents);
  });
  await app.user.click(screen.getByRole('button', { name: 'KI-Agenten' }));
  await screen.findByRole('region', { name: 'Broker' });
  return { ...app, agents: app.backend.agents as FakeAgents };
}

/** Opens the second step of the setup. */
async function openVaults(prepare: (agents: FakeAgents) => void) {
  const app = await openView(prepare);
  await app.user.click(view().getByRole('button', { name: 'Broker einrichten …' }));
  const machine = await dialog('Broker einrichten · 1 von 2: Rechner');
  expect(await machine.findByText(/^sudo -u symbolon-broker /)).toBeTruthy();
  const copy = vi.spyOn(app.agents, 'copyCommand');
  await app.user.click(machine.getByRole('button', { name: 'Befehl kopieren' }));
  expect(copy).toHaveBeenCalledWith(true);
  await app.user.type(await machine.findByRole('textbox', { name: 'Fingerabdruck, den der Rechner anzeigt' }), FakeAgents.FINGERPRINT);
  await app.user.click(machine.getByRole('button', { name: 'Weiter' }));
  return { ...app, form: await dialog('Broker einrichten · 2 von 2: Tresor') };
}

describe('BrokerSection (spec/22 BR-1)', () => {
  it('sets up a broker with a vault whose content it shows', async () => {
    const { user, form, agents } = await openVaults((a) => {
      a.brokerList = [];
    });
    const vault = await form.findByRole('combobox', { name: 'Tresor, den der Broker lesen darf' });
    const submit = form.getByRole<HTMLButtonElement>('button', { name: 'Tresor freigeben' });
    expect(submit.disabled).toBe(true); // no vault is chosen for the user
    expect(form.queryByText('Darin liegt jetzt')).toBeNull();
    await user.selectOptions(vault, 'Broker');
    expect(form.getAllByRole('listitem').map((i) => i.textContent)).toEqual(['policy', 'ssh-ca']);
    expect(form.getByText(/^Der Broker liest diesen Tresor, ohne dich zu fragen/)).toBeTruthy();
    await expectAccessible();
    await user.selectOptions(vault, 'CI');
    expect(form.getByText('noch nichts')).toBeTruthy();
    const save = vi.spyOn(agents, 'saveBroker');
    save.mockRejectedValueOnce(new BackendError('not-found'));
    await user.click(submit);
    expect((await form.findByRole('alert')).textContent).toMatch(/^Dieser Rechner wartet nicht mehr/);
    save.mockRejectedValueOnce(new BackendError('unavailable'));
    await user.click(submit);
    expect(await screen.findByText(/nicht erreichbar/)).toBeTruthy();
    await user.click(submit);
    expect(await screen.findByText('Der Broker liest jetzt den Tresor „CI“')).toBeTruthy();
    expect(save).toHaveBeenCalledWith('ci');
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(await view().findByText('liest den Tresor „CI“, ohne dich zu fragen')).toBeTruthy();
  });

  it('says what is missing without a vault for it, and when the vaults cannot be read', async () => {
    const { user, form, agents } = await openVaults((a) => {
      a.vaults = [];
      vi.spyOn(a, 'brokerVaults').mockRejectedValueOnce(new BackendError('unavailable'));
    });
    await user.click(await form.findByRole('button', { name: 'Erneut versuchen' }));
    expect(await form.findByText(/^Du hast noch keinen passenden Tresor/)).toBeTruthy();
    expect(form.getByRole<HTMLButtonElement>('button', { name: 'Tresor freigeben' }).disabled).toBe(true);
    await user.click(form.getByRole('button', { name: 'Abbrechen' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(agents.brokerList).toHaveLength(1);
  });

  it('shows what a broker issues, opens its rules, and names items it cannot read', async () => {
    const { user } = await openView((a) => {
      const broker = sampleBroker();
      a.brokerList = [{ ...broker, items: [...broker.items, { ...broker.items[0]!, title: '' }] }];
    });
    await view().findByText('Aktiv');
    expect(view().getAllByRole('listitem').slice(1).map((i) => i.textContent)).toEqual([
      'diag-web→web-01.example.orgSSH · höchstens 1 h',
      'gh-issuesToken · höchstens 15 min',
    ]);
    await expectAccessible();
    await user.click(view().getByRole('button', { name: REMOVE }));
    const ask = await dialog('Broker entfernen?');
    expect(ask.getByText(/auch dort, wo es gilt: ssh-ca, \S/)).toBeTruthy();
    await user.click(ask.getByRole('button', { name: 'Abbrechen' }));
    await user.click(view().getByRole('button', { name: 'Regeln öffnen' }));
    expect(await screen.findByRole('heading', { name: 'Forgejo' })).toBeTruthy();
  });

  it('explains a broker without rules, one that issues nothing to agents and a removal that broke off', async () => {
    const broker = sampleBroker();
    await openView((a) => {
      a.brokerList = [
        { ...broker, machineId: 'b2', policyId: '', valid: false, roles: [] },
        { ...broker, machineId: 'b3', roles: [] },
        { ...broker, machineId: 'b4', active: false },
      ];
    });
    expect(await view().findByText('Keine Regeln')).toBeTruthy();
    expect(view().getAllByRole('button', { name: 'Regeln öffnen' })).toHaveLength(2);
    expect(view().getByText(/^Dieser Rechner stellt Agenten nichts aus, bis/)).toBeTruthy();
    expect(view().getByText('Die Regeln enthalten keinen Zugang für Agenten.')).toBeTruthy();
    expect(view().getByText('Nicht ganz entfernt')).toBeTruthy();
    expect(view().getByText(/^Der Server lässt ihn nicht mehr zu/)).toBeTruthy();
  });

  it('removes a broker after naming what to renew and the agents that used it', async () => {
    const { user, agents } = await openView((a) => {
      const web = { handle: 'web', secret: 'diag-web', destination: 'web-01.example.org', plain: false, windowSeconds: 300, itemId: '', field: '', totp: false, brokerId: 'b1', ssh: true, allow: [] };
      void a.list().then((list) => {
        list.forEach((agent) => agent.secrets.push(web)); // one of them is revoked
      });
    });
    await user.click(await view().findByRole('button', { name: REMOVE }));
    const ask = await dialog('Broker entfernen?');
    expect(ask.getByText(/auch dort, wo es gilt: ssh-ca$/)).toBeTruthy();
    expect(ask.getByText('Betrifft diese Agenten: claude-ci')).toBeTruthy();
    await expectAccessible();
    vi.spyOn(agents, 'removeBroker').mockImplementationOnce(() => {
      agents.brokerList = [{ ...sampleBroker(), active: false, items: [] }];
      return Promise.reject(new BackendError('unavailable'));
    });
    await user.click(ask.getByRole('button', { name: 'Entfernen' }));
    expect(await screen.findByText(/nicht erreichbar/)).toBeTruthy();
    expect(await view().findByText('Nicht ganz entfernt')).toBeTruthy();
    await user.click(view().getByRole('button', { name: REMOVE }));
    const again = await dialog('Broker entfernen?');
    expect(again.queryByText(/auch dort, wo es gilt/)).toBeNull();
    await user.click(again.getByRole('button', { name: 'Entfernen' }));
    expect(await screen.findByText('Der Broker ist entfernt')).toBeTruthy();
    await waitFor(() => {
      expect(view().queryByRole('list')).toBeNull();
    });
  });

  it('names every vault that a removal takes from the machine', async () => {
    const { user } = await openView((a) => {
      const broker = sampleBroker();
      a.brokerList = [broker, { ...broker, vaultId: 'ci', vault: 'CI', items: [{ ...broker.items[1]!, title: 'ci-token' }] }];
    });
    await user.click(await view().findByRole('button', { name: REMOVE }));
    const ask = await dialog('Broker entfernen?');
    expect(ask.getByText(/^Er kann „Broker“, „CI“ nicht mehr lesen/)).toBeTruthy();
    expect(ask.getByText(/auch dort, wo es gilt: ssh-ca, ci-token$/)).toBeTruthy();
  });

  it('takes the only vault there is', async () => {
    const { form } = await openVaults((a) => {
      a.vaults = a.vaults.slice(0, 1);
    });
    expect((await form.findByRole<HTMLSelectElement>('combobox')).value).toBe('broker');
    expect(form.getByRole<HTMLButtonElement>('button', { name: 'Tresor freigeben' }).disabled).toBe(false);
  });

  it('can ask again when the brokers cannot be read', async () => {
    const { user } = await openView((a) => {
      vi.spyOn(a, 'brokers').mockRejectedValueOnce(new BackendError('unavailable'));
    });
    await user.click(await view().findByRole('button', { name: 'Erneut versuchen' }));
    expect(await view().findByText('Aktiv')).toBeTruthy();
  });
});
