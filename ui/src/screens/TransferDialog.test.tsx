import { act, screen, waitFor, within } from '@testing-library/react';
import type userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { FakeBackend, FakeOptions } from '../backend/fake';
import { sampleData } from '../backend/sample';
import type { TransferredItem, TransferResult, TransferTarget } from '../backend/transfer-types';
import { BackendError } from '../backend/types';
import { expectAccessible, renderApp } from '../test/helpers';

type User = ReturnType<typeof userEvent.setup>;

const button = (name: string | RegExp) => screen.getByRole('button', { name });
const has = (text: string | RegExp) => screen.findByText(text);
const toast = () => screen.getAllByRole('status').map((e) => e.textContent);

/** Selects items and opens the dialog. */
async function open(names: RegExp[], options: FakeOptions = {}) {
  const app = await renderApp(options);
  await app.user.click(await screen.findByRole('button', { name: 'Auswählen' }));
  for (const name of names) {
    await app.user.click(await screen.findByRole('checkbox', { name }));
  }
  await app.user.click(button('Verschieben oder kopieren'));
  await screen.findByRole('dialog');
  return app;
}

const choose = async (user: User, name: RegExp) => user.click(await screen.findByRole('radio', { name }));
const titles = async (backend: FakeBackend, vaultId: string) =>
  (await backend.listItems({ scope: { kind: 'vault', vaultId }, text: '', filter: 'all' })).map((i) => i.title).sort();

const moved = (id: string, place: TransferredItem['place'] = 'target', open = place === 'source') => ({ id, place, open });

/** Plans the target with these steps and facts. */
function plans(backend: FakeBackend, facts: Partial<TransferTarget>) {
  const plan = backend.planTransfer.bind(backend);
  return vi.spyOn(backend, 'planTransfer').mockImplementation(async (ids, move) => {
    const result = await plan(ids, move);
    return { ...result, targets: result.targets.map((t) => (t.vaultId === 'household' ? { ...t, ...facts } : t)) };
  });
}

const answers = (backend: FakeBackend, ...results: (Partial<TransferResult> | Error)[]) => {
  const spy = vi.spyOn(backend, 'transferItems');
  for (const r of results) {
    spy.mockImplementationOnce(() => (r instanceof Error ? Promise.reject(r) : Promise.resolve({ items: [], code: '', retry: true, ...r })));
  }
  return spy;
};

describe('TransferDialog', () => {
  it('chooses nothing beforehand, names number and target, and moves', async () => {
    const { user, backend } = await open([/^Bank/, /^Mail/]);
    expect(await screen.findByRole('dialog', { name: '2 Einträge verschieben oder kopieren' })).toBeTruthy();
    await screen.findByRole('radio', { name: /^Haushalt/ });
    expect(screen.getAllByRole('radio').filter((r) => (r as HTMLInputElement).checked)).toHaveLength(1); // "Verschieben"
    expect(button('Verschieben').hasAttribute('disabled')).toBe(true);
    expect(screen.getByRole('radio', { name: 'Streaming von Mia nur lesen' }).hasAttribute('disabled')).toBe(true);
    expect(screen.getByRole('radio', { name: 'homelab 2 Dienste' })).toBeTruthy();
    expect(screen.getByRole('radio', { name: /^Entwicklung von Team Infrastruktur nur du/ })).toBeTruthy();
    await choose(user, /^Haushalt/);
    expect(await has(/^Mara und Jonas können danach alles in diesen Einträgen lesen$/)).toBeTruthy();
    expect(screen.getByText(/^Auch Passkeys, Einmalcodes, Notizen und Anhänge\./)).toBeTruthy();
    expect(screen.getByText('Ältere Versionen bleiben 30 Tage im Papierkorb von „Privat“.')).toBeTruthy();
    expect(screen.queryByText(/Der Tresor gehört/)).toBeNull();
    await expectAccessible();
    await user.click(button('2 nach „Haushalt“ verschieben'));
    await waitFor(() => {
      expect(toast()).toContain('2 Einträge sind jetzt in „Haushalt“');
    });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.queryByRole('checkbox')).toBeNull();
    expect(await titles(backend, 'household')).toEqual(['Bank', 'Mail', 'Versicherung', 'WLAN Zuhause']);
    expect(await titles(backend, 'private')).not.toContain('Bank');
  });

  it('copies a single item from its view and keeps it open', async () => {
    const { user, backend } = await renderApp();
    await user.click(await screen.findByRole('button', { name: /^Bank/ }));
    await user.click(await screen.findByRole('button', { name: 'Verschieben oder kopieren' }));
    await choose(user, /^Kopieren/);
    await choose(user, /^homelab/);
    expect(await has('2 Dienste können danach alles in diesen Einträgen lesen')).toBeTruthy();
    expect(screen.getByText(/^Eine Kopie ändert sich nicht mit/)).toBeTruthy();
    await user.click(button('Nach „homelab“ kopieren'));
    await waitFor(() => {
      expect(toast()).toContain('1 Eintrag ist jetzt in „homelab“');
    });
    expect(screen.getByRole('heading', { name: 'Bank' })).toBeTruthy();
    expect(await titles(backend, 'homelab')).toContain('Bank');
    // Moved away, the item is not open any more.
    await user.click(button('Verschieben oder kopieren'));
    await choose(user, /^Entwicklung/);
    expect(await has(/Der Tresor gehört der Organisation „Team Infrastruktur“/)).toBeTruthy();
    await user.click(button('Nach „Entwicklung“ verschieben'));
    expect(await screen.findByRole('heading', { name: 'Kein Eintrag ausgewählt' })).toBeTruthy();
  });

  it('only copies what may only be read', async () => {
    const { user } = await open([/^Netflix/]);
    expect(await has('Diese Einträge darfst du nur lesen, deshalb geht nur Kopieren.')).toBeTruthy();
    expect(screen.getByRole('radio', { name: 'Verschieben' }).hasAttribute('disabled')).toBe(true);
    await choose(user, /^Privat/);
    expect(button('Nach „Privat“ kopieren')).toBeTruthy();
    await user.click(button('Abbrechen'));
    expect(screen.getByRole('heading', { name: '1 ausgewählt' })).toBeTruthy();
  });

  it('says what stays, who loses the items and what to set up again', async () => {
    const { user } = await open([/^WLAN/, /^SSH deploy-key/, /^Netflix/, /^Bank/]);
    await choose(user, /^Privat/);
    expect(await has('Bleibt, wo es ist: „Netflix“ (nur lesen), „Bank“ (liegt schon dort)')).toBeTruthy();
    expect(screen.getByText(/^Mara und Jonas haben diese Einträge danach nicht mehr$/)).toBeTruthy();
    expect(screen.getByText(/^Im Papierkorb dort bleiben sie noch 30 Tage lesbar\./)).toBeTruthy();
    expect(screen.getByText('Danach neu einrichten: SSH-Schlüssel „SSH deploy-key“.')).toBeTruthy();
    expect(screen.queryByText(/danach alles in diesen Einträgen lesen/)).toBeNull();
    expect(button('2 nach „Privat“ verschieben')).toBeTruthy();
  });

  it('names the limits of a vault of somebody else', async () => {
    const app = await renderApp();
    plans(app.backend, { owner: 'Bob', readers: [], emergency: ['Carol'], until: '2027-02-03T10:00:00Z', noReturn: true });
    await app.user.click(await screen.findByRole('button', { name: /^Bank/ }));
    await app.user.click(await screen.findByRole('button', { name: 'Verschieben oder kopieren' }));
    await choose(app.user, /^Haushalt von Bob/);
    expect(
      await has('Zugriff im Notfall: Carol. Der Tresor gehört Bob. Nimmt Bob dir den Zugriff, hast du sie nicht mehr. Dein Zugriff endet am 03.02.2027. Aus diesem Tresor bekommst du sie nicht wieder heraus.'),
    ).toBeTruthy();
  });

  it('offers a new vault when there is no other, and goes on with it', async () => {
    const data = sampleData(Date.now());
    data.vaults = data.vaults.filter((v) => v.id === 'private');
    data.items = data.items.filter((i) => i.detail.vaultId === 'private');
    const { user } = await open([/^Bank/], { data });
    expect(await screen.findByRole('dialog', { name: 'Du hast noch keinen anderen Tresor' })).toBeTruthy();
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Neuer Tresor' }));
    await user.type(await screen.findByLabelText('Name'), 'Familie');
    await user.click(button('Anlegen'));
    await choose(user, /^Familie nur du/);
    await user.click(button('Nach „Familie“ verschieben'));
    await waitFor(() => {
      expect(toast()).toContain('1 Eintrag ist jetzt in „Familie“');
    });
  });

  it('offers no new vault where none can be made', async () => {
    const data = sampleData(Date.now());
    data.vaults = data.vaults.filter((v) => v.id === 'private');
    await open([/^Bank/], { data, sharing: false });
    await has('Du hast noch keinen anderen Tresor');
    expect(within(screen.getByRole('dialog')).queryByRole('button', { name: 'Neuer Tresor' })).toBeNull();
  });

  it('shows a failed plan', async () => {
    const { backend, user } = await renderApp();
    backend.setFailure('planTransfer', 'unavailable');
    await user.click(await screen.findByRole('button', { name: /^Bank/ }));
    await user.click(await screen.findByRole('button', { name: 'Verschieben oder kopieren' }));
    expect(await has('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    backend.setFailure('planTransfer', null);
    await user.click(button('Erneut versuchen'));
    expect(await screen.findByRole('radio', { name: /^Haushalt/ })).toBeTruthy();
  });

  it('asks again when somebody else reads the vault by now, and writes nothing until then', async () => {
    const { user, backend } = await renderApp();
    const plan = plans(backend, { steps: [['bank'], ['mail', 'shop']] });
    await user.click(await screen.findByRole('button', { name: 'Auswählen' }));
    for (const name of [/^Bank/, /^Mail/, /^Shop/]) {
      await user.click(screen.getByRole('checkbox', { name }));
    }
    await user.click(button('Verschieben oder kopieren'));
    await choose(user, /^Haushalt/);
    const spy = answers(backend, { items: [moved('bank')] }, {
      items: [moved('mail', 'source'), moved('shop', 'source')], code: 'changed', retry: false,
    });
    plan.mockRestore();
    plans(backend, { readers: [{ id: 'a2', name: 'Mia' }, { id: 'a7', name: 'Dave' }], shown: ['a2', 'a7'] });
    await user.click(button('3 nach „Haushalt“ verschieben'));
    expect(await has('Seit eben liest auch Dave mit.')).toBeTruthy();
    expect(screen.getByText('1 von 3 sind schon in „Haushalt“, der Rest wartet.')).toBeTruthy();
    expect(screen.getByText('Mia und Dave können danach alles in diesen Einträgen lesen')).toBeTruthy();
    expect(spy).toHaveBeenCalledTimes(2);
    answers(backend, { items: [moved('mail'), moved('shop')] });
    await user.click(button('2 nach „Haushalt“ verschieben'));
    await waitFor(() => {
      expect(toast()).toContain('3 Einträge sind jetzt in „Haushalt“');
    });
    expect(spy).toHaveBeenLastCalledWith(['shop', 'mail'], 'household', true, ['a2', 'a7']);
  });

  it('asks again for any other change', async () => {
    const { user, backend } = await open([/^Bank/]);
    await choose(user, /^Haushalt/);
    answers(backend, { items: [moved('bank', 'source')], code: 'changed', retry: false });
    await user.click(button('Nach „Haushalt“ verschieben'));
    expect(await has('Eben hat sich etwas geändert. Sieh es dir noch einmal an.')).toBeTruthy();
    expect(screen.getByText('Es wurde noch nichts übertragen.')).toBeTruthy();
    expect(button('Nach „Haushalt“ verschieben')).toBeTruthy();
  });

  it('shows the progress and stops after the running step', async () => {
    const { user, backend } = await renderApp();
    plans(backend, { steps: [['bank'], ['mail']] });
    await user.click(await screen.findByRole('button', { name: 'Auswählen' }));
    await user.click(screen.getByRole('checkbox', { name: /^Bank/ }));
    await user.click(screen.getByRole('checkbox', { name: /^Mail/ }));
    await user.click(button('Verschieben oder kopieren'));
    await choose(user, /^Haushalt/);
    let finish: (r: TransferResult) => void = () => undefined;
    const spy = vi.spyOn(backend, 'transferItems').mockImplementationOnce(() => new Promise((resolve) => (finish = resolve)));
    await user.click(button('2 nach „Haushalt“ verschieben'));
    expect(await screen.findByRole('dialog', { name: 'Wird nach „Haushalt“ verschoben' })).toBeTruthy();
    expect(screen.getByRole('progressbar', { name: '0 von 2 Einträgen' })).toBeTruthy();
    await expectAccessible();
    await user.click(button('Anhalten'));
    expect(button('Hört nach diesem Schritt auf …').hasAttribute('disabled')).toBe(true);
    act(() => {
      finish({ items: [moved('bank')], code: '', retry: true });
    });
    expect(await screen.findByRole('dialog', { name: 'Nicht alles ging' })).toBeTruthy();
    expect(screen.getByText('1 Eintrag ist jetzt in „Haushalt“')).toBeTruthy();
    expect(screen.getByText('1 Eintrag liegt noch am alten Ort')).toBeTruthy();
    expect(screen.getByText('„Mail“')).toBeTruthy();
    expect(spy).toHaveBeenCalledTimes(1);
    await user.click(button('Erneut versuchen'));
    await waitFor(() => {
      expect(toast()).toContain('2 Einträge sind jetzt in „Haushalt“');
    });
    expect(spy).toHaveBeenLastCalledWith(['mail'], 'household', true, ['a2', 'a3']);
  });

  it('says for every item what became of it', async () => {
    const { user, backend } = await open([/^Bank/, /^Mail/, /^Shop/, /^Kredit/, /^Alex/, /^Hyper/, /^Forgejo F/]);
    await choose(user, /^Haushalt/);
    answers(backend, {
      items: [
        moved('bank'),
        moved('mail', 'newer'),
        moved('shop', 'both'),
        moved('card', 'unknown'),
        moved('identity', 'gone'),
      ],
    }, { items: [moved('hypervisor', 'gone'), moved('forgejo', 'gone')] });
    await user.click(button('7 nach „Haushalt“ verschieben'));
    expect(await screen.findByRole('dialog', { name: 'Fertig' })).toBeTruthy();
    for (const text of [
      '1 Eintrag ist jetzt in „Haushalt“',
      '„Mail“',
      /Die neuere Fassung liegt in „Privat“, die ältere in „Haushalt“\.$/,
      /^Die Kopie ist fertig, das Original/,
      '1 Eintrag liegt wahrscheinlich schon in „Haushalt“',
      '3 Einträge liegen nicht mehr am alten Ort',
      'Sieh auch im Papierkorb nach.',
    ]) {
      expect(screen.getByText(text)).toBeTruthy();
    }
    // Trying again would make a second copy, so nothing offers it.
    expect(screen.queryByRole('button', { name: 'Erneut versuchen' })).toBeNull();
    await expectAccessible();
    await user.click(button('Schließen'));
    expect(screen.queryByRole('checkbox')).toBeNull();
  });

  it('leads to the trash when the server is full', async () => {
    const { user, backend } = await open([/^Bank/]);
    await choose(user, /^Haushalt/);
    answers(backend, { items: [moved('bank', 'source')], code: 'storage-full', retry: false });
    await user.click(button('Nach „Haushalt“ verschieben'));
    expect(await has('Der Speicher auf dem Server ist voll. Leere zuerst den Papierkorb.')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Erneut versuchen' })).toBeNull();
    await user.click(button('Papierkorb öffnen'));
    expect(await screen.findByRole('heading', { name: 'Papierkorb' })).toBeTruthy();
  });

  it('tries again after a failure', async () => {
    const { user, backend } = await open([/^Bank/]);
    await choose(user, /^Haushalt/);
    answers(backend, new BackendError('unavailable'));
    await user.click(button('Nach „Haushalt“ verschieben'));
    expect(await has('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    expect(screen.getByText('1 Eintrag liegt noch am alten Ort')).toBeTruthy();
    await user.click(button('Erneut versuchen'));
    await waitFor(() => {
      expect(toast()).toContain('1 Eintrag ist jetzt in „Haushalt“');
    });
  });

  it('ends a retry whose items left their vault meanwhile', async () => {
    const { user, backend } = await open([/^Bank/, /^Mail/]);
    await choose(user, /^Haushalt/);
    answers(
      backend,
      { items: [moved('bank', 'both', true), moved('mail', 'source')], code: 'write-lost' },
      { items: [moved('bank', 'gone'), moved('mail', 'gone')] },
    );
    await user.click(button('2 nach „Haushalt“ verschieben'));
    // The copy is saved, so the reason does not say that nothing was.
    expect(await has('Dieser Tresor nimmt keine Änderungen von dir mehr an.')).toBeTruthy();
    await user.click(await screen.findByRole('button', { name: 'Erneut versuchen' }));
    expect(await has('2 Einträge liegen nicht mehr am alten Ort')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Erneut versuchen' })).toBeNull();
  });

  it.each(['both', 'unknown'] as const)('does not forget a copy (%s) when a retry fails or has to ask again', async (place) => {
    const { user, backend } = await open([/^Bank/]);
    await choose(user, /^Haushalt/);
    const note = place === 'both' ? '1 Eintrag liegt jetzt in beiden Tresoren' : '1 Eintrag liegt wahrscheinlich schon in „Haushalt“';
    const source = { items: [moved('bank', 'source')] };
    answers(backend, { items: [moved('bank', place, true)], code: 'unavailable' }, { ...source, code: 'unavailable' }, { ...source, code: 'changed' });
    await user.click(button('Nach „Haushalt“ verschieben'));
    for (let i = 0; i < 2; i++) {
      expect(await has(note)).toBeTruthy();
      expect(screen.queryByText(/noch am alten Ort/)).toBeNull();
      await user.click(button('Erneut versuchen'));
    }
    expect(await has('Kopien können schon in „Haushalt“ liegen.')).toBeTruthy();
    expect(screen.queryByText(/noch nichts übertragen/)).toBeNull();
    await user.click(button('Abbrechen'));
    expect(screen.queryByRole('checkbox')).toBeNull();
  });

  it('believes a retry that went through and says that the copy is gone', async () => {
    const { user, backend } = await open([/^Bank/]);
    await choose(user, /^Haushalt/);
    answers(backend, { items: [moved('bank', 'both', true)], code: 'unavailable' }, { items: [moved('bank', 'source')] });
    await user.click(button('Nach „Haushalt“ verschieben'));
    await user.click(await screen.findByRole('button', { name: 'Erneut versuchen' }));
    expect(await has('1 Eintrag liegt noch am alten Ort')).toBeTruthy();
    expect(screen.queryByText('1 Eintrag liegt jetzt in beiden Tresoren')).toBeNull();
  });

  it('asks for another vault when the chosen one is gone, and says what is where', async () => {
    const { user, backend } = await open([/^Bank/, /^Mail/]);
    const plan = plans(backend, { steps: [['bank'], ['mail']] });
    await choose(user, /^Kopieren/);
    await choose(user, /^Haushalt/);
    answers(backend, { items: [moved('bank')] }, new BackendError('changed'));
    plan.mockRestore();
    const real = backend.planTransfer.bind(backend);
    vi.spyOn(backend, 'planTransfer').mockImplementation(async (ids, move) => {
      const result = await real(ids, move);
      return { ...result, targets: result.targets.filter((v) => v.vaultId !== 'household') };
    });
    await user.click(button('2 nach „Haushalt“ kopieren'));
    expect(await has('1 von 2 sind schon in „Haushalt“, der Rest wartet.')).toBeTruthy();
    expect(screen.getByText('Eben hat sich etwas geändert. Sieh es dir noch einmal an.')).toBeTruthy();
    expect(screen.queryByRole('radio', { name: /^Haushalt/ })).toBeNull();
    await choose(user, /^homelab/);
    answers(backend, { items: [moved('mail')] });
    await user.click(button('Nach „homelab“ kopieren'));
    expect(await has('1 Eintrag ist jetzt in „Haushalt“')).toBeTruthy();
    expect(screen.getByText('1 Eintrag ist jetzt in „homelab“')).toBeTruthy();
  });

  it('keeps the selection when everything is still at the old place', async () => {
    const { user, backend } = await open([/^Bank/]);
    await choose(user, /^Haushalt/);
    answers(backend, { items: [moved('bank', 'source')], code: 'unavailable' });
    await user.click(button('Nach „Haushalt“ verschieben'));
    await has('1 Eintrag liegt noch am alten Ort');
    await user.click(button('Schließen'));
    expect(screen.getByRole('heading', { name: '1 ausgewählt' })).toBeTruthy();
  });

  it.each([
    ['move', /^Das Verschieben wurde unterbrochen\. Was fehlt, liegt noch am alten Ort\./],
    ['copy', /^Das Kopieren wurde unterbrochen\. Die Originale sind unverändert\./],
  ])('leaves a message without names after a lock (%s)', async (what, text) => {
    const { user, backend } = await open([/^Bank/]);
    if (what === 'copy') {
      await choose(user, /^Kopieren/);
    }
    await choose(user, /^Haushalt/);
    vi.spyOn(backend, 'transferItems').mockImplementationOnce(async () => {
      await backend.lock();
      throw new BackendError('locked');
    });
    await user.click(button(/^Nach „Haushalt“/));
    const message = await screen.findByText(text);
    expect(document.body.textContent).not.toContain('Bank');
    expect(screen.queryByRole('button', { name: 'Erneut versuchen' })).toBeNull();
    await act(() => backend.unlock());
    expect(await screen.findByRole('heading', { name: 'Alle Einträge' })).toBeTruthy();
    expect(message.isConnected).toBe(true);
    await user.click(button('Schließen'));
    expect(screen.queryByText(text)).toBeNull();
  });
});
