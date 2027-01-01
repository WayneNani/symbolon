import { screen, waitFor, within } from '@testing-library/react';
import type userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { ContactView } from '../backend/contacts-types';
import type { EmergencyRequest } from '../backend/emergency-types';
import type { FakeBackend } from '../backend/fake';
import type { FakeContacts } from '../backend/fake-contacts';
import type { FakeEmergency } from '../backend/fake-emergency';
import { expectAccessible, renderApp } from '../test/helpers';

type User = ReturnType<typeof userEvent.setup>;

const toast = async (text: string) => {
  await waitFor(() => {
    expect(screen.getAllByRole('status').at(-1)?.textContent).toBe(text);
  });
};
const dialog = async (name: string | RegExp) => within(await screen.findByRole('dialog', { name }));
const card = () => within(screen.getByRole('region', { name: 'Notfallzugang' }));
const row = (title: string) => within(card().getByText(title, { selector: 'b' }).closest('li') as HTMLElement);

/** Opens the settings with the emergency access as prepare left it. */
async function open(prepare: (e: FakeEmergency) => void = () => undefined) {
  const app = await renderApp({}, (b: FakeBackend) => {
    prepare(b.emergency as FakeEmergency);
  });
  await app.user.click(screen.getByRole('button', { name: 'Einstellungen' }));
  await screen.findByRole('region', { name: 'Notfallzugang' });
  await waitFor(() => {
    expect(card().queryByText('Wird geladen …')).toBeNull();
  });
  return { ...app, emergency: app.backend.emergency as FakeEmergency };
}

const confirm = async (user: User, title: string, button: string) => {
  const d = await dialog(title);
  await expectAccessible();
  await user.click(d.getByRole('button', { name: button }));
};

describe('the own emergency access', () => {
  it('is set up with compared contacts and ended', async () => {
    const { user, emergency, backend } = await open();
    const people = (backend.contacts as FakeContacts).peek();
    const verified = [...people];
    people.push({ ...(people[1] as ContactView), accountId: 'c9', name: 'Neu' }); // not compared
    for (const c of verified) {
      c.pin = 'verified';
    }
    await user.click(card().getByRole('button', { name: 'Einrichten …' }));
    const d = await dialog('Notfallzugang einrichten');
    const submit = d.getByRole<HTMLButtonElement>('button', { name: 'Einrichten' });
    const boxes = await d.findAllByRole('checkbox');
    expect(boxes).toHaveLength(3); // the fourth is not offered
    for (const box of boxes) {
      await user.click(box);
    }
    await user.selectOptions(d.getByRole('combobox', { name: 'So viele müssen zustimmen' }), '3 von 3');
    await user.click(boxes[2] as HTMLElement);
    expect(d.getByRole<HTMLSelectElement>('combobox', { name: 'So viele müssen zustimmen' }).value).toBe('2');
    await user.selectOptions(d.getByRole('combobox', { name: 'Wartezeit' }), '30 Tage');
    await expectAccessible();
    await user.click(boxes[1] as HTMLElement);
    expect(submit.disabled).toBe(true); // nobody opens it alone
    await user.click(boxes[1] as HTMLElement);
    await user.click(submit);
    await toast('Der Notfallzugang ist bereit.');
    const chosen = verified.slice(0, 2);
    expect(emergency.calls).toEqual([['setupEmergency', chosen.map((c) => c.accountId), 2, 30]]);
    expect(await card().findByText('2 von 2 müssen zustimmen · 30 Tage Wartezeit')).toBeTruthy();
    expect(card().getByText(chosen.map((c) => c.name).join(', '))).toBeTruthy();
    expect(card().getByText('Bereit')).toBeTruthy();
    await user.click(card().getByRole('button', { name: 'Aufheben …' }));
    await confirm(user, 'Notfallzugang aufheben?', 'Aufheben');
    await toast('Der Notfallzugang ist aufgehoben.');
    expect(await card().findByRole('button', { name: 'Einrichten …' })).toBeTruthy();
  });

  it('is finished after it broke off', async () => {
    const { user, emergency } = await open((e) => {
      e.view.setup = { trustees: ['Kim', 'Alex'], threshold: 2, waitDays: 14, ready: false };
      e.setFailure('finishEmergency', 'unavailable');
    });
    expect(card().getByText(/haben ihre Anteile noch nicht/)).toBeTruthy();
    await user.click(card().getByRole('button', { name: 'Fertig einrichten' }));
    await toast('Der Dienst ist gerade nicht erreichbar.');
    emergency.setFailure('finishEmergency', null);
    await user.click(card().getByRole('button', { name: 'Fertig einrichten' }));
    await toast('Der Notfallzugang ist bereit.');
    expect(await card().findByText('Bereit')).toBeTruthy();
  });

  it('needs two compared contacts', async () => {
    const { user, backend } = await open();
    const contacts = backend.contacts as FakeContacts;
    contacts.fail = 'unavailable';
    await user.click(card().getByRole('button', { name: 'Einrichten …' }));
    let d = await dialog('Notfallzugang einrichten');
    expect(await d.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    await user.click(d.getByRole('button', { name: 'Abbrechen' }));
    contacts.peek().splice(0);
    await user.click(card().getByRole('button', { name: 'Einrichten …' }));
    d = await dialog('Notfallzugang einrichten');
    expect(await d.findByText(/mindestens zwei Kontakte/)).toBeTruthy();
  });

  it('refuses a request against it', async () => {
    const own: EmergencyRequest = {
      id: 'x', hash: 'h', state: 'own', ownerId: 'me', owner: 'Ich', requester: 'Kim', seen: null, releaseAt: null, shares: 0, needed: 0,
    };
    const { user, emergency } = await open((e) => {
      e.view.setup = { trustees: ['Kim', 'Alex'], threshold: 2, waitDays: 14, ready: true };
      e.view.requests.unshift(own);
      e.view.incomplete = true;
    });
    expect(card().getByText(/Hier kann etwas fehlen/)).toBeTruthy();
    await user.click(row('Kim möchte an dein Konto').getByRole('button', { name: 'Ablehnen …' }));
    await confirm(user, 'Notfallzugang aufheben?', 'Aufheben');
    await waitFor(() => {
      expect(card().queryByText('Kim möchte an dein Konto')).toBeNull();
    });
    expect(emergency.calls).toEqual([['revokeEmergency']]);
  });
});

describe('a trustee', () => {
  const title = 'Kim möchte an das Konto von Robin';
  const state = (s: EmergencyRequest['state']) => (e: FakeEmergency) => {
    e.view.requests = e.view.requests.map((r) => (r.id === 'r1' ? { ...r, state: s } : r));
  };

  it('asks for access', async () => {
    const { user, emergency } = await open((e) => {
      e.view.trusts.push({ accountId: 'pat', name: 'Pat', threshold: 0, waitDays: 0 });
    });
    expect(row('Pat').getByText('Gerade nicht prüfbar')).toBeTruthy();
    expect(row('Pat').queryByRole('button')).toBeNull();
    expect(row('Alex').queryByRole('button')).toBeNull(); // asked already
    await user.click(row('Robin').getByRole('button', { name: 'Robin: Zugang anfragen …' }));
    await confirm(user, 'Zugang zum Konto von Robin anfragen?', 'Anfragen');
    await toast('Angefragt. Sag den anderen Vertrauenspersonen Bescheid.');
    expect(emergency.calls).toEqual([['requestEmergency', 'robin']]);
    expect((await card().findByText('1 von 2 Anteilen da')).closest('li')?.textContent).toContain('Wartet');
  });

  it('approves only after the wait and after trying to reach the owner', async () => {
    const waiting = await open();
    expect(row(title).getByText(/^Freigeben kannst du ab /)).toBeTruthy();
    expect(row(title).queryByRole('button')).toBeNull();
    waiting.unmount();
    const { user, emergency } = await open(state('ready'));
    await user.click(row(title).getByRole('button', { name: 'Freigeben …' }));
    const d = await dialog('Anteil für Kim freigeben?');
    expect(d.getByRole<HTMLButtonElement>('button', { name: 'Freigeben' }).disabled).toBe(true);
    await user.click(d.getByRole('checkbox', { name: 'Ich habe versucht, Robin zu erreichen' }));
    await expectAccessible();
    emergency.setFailure('approveEmergency', 'changed');
    await user.click(d.getByRole('button', { name: 'Freigeben' }));
    expect((await d.findByRole('alert')).textContent).toContain('Es wurde nichts freigegeben');
    emergency.setFailure('approveEmergency', 'unavailable');
    await user.click(d.getByRole('button', { name: 'Freigeben' }));
    await toast('Der Dienst ist gerade nicht erreichbar.');
    emergency.setFailure('approveEmergency', null);
    await user.click(d.getByRole('button', { name: 'Freigeben' }));
    await toast('Dein Anteil ist freigegeben.');
    expect(await row(title).findByText('Freigegeben')).toBeTruthy();
    expect(emergency.calls).toEqual([['approveEmergency', 'r1', 'h']]);
  });

  it.each([
    ['unchecked', /lässt sich gerade nicht prüfen/],
    ['invalid', /nicht echt/],
  ] as const)('gets no button for an %s request', async (s, text) => {
    await open(state(s));
    expect(row(title).getByText(text)).toBeTruthy();
    expect(row(title).queryByRole('button')).toBeNull();
  });

  it('opens the account of the owner beside the own one and goes back', async () => {
    const { user, emergency } = await open();
    await user.click(row('Deine Anfrage für das Konto von Alex').getByRole('button', { name: 'Konto öffnen …' }));
    const d = await dialog('Konto von Alex öffnen?');
    const name = d.getByRole('textbox', { name: 'Benutzername von Alex beim Server' });
    await user.clear(name);
    expect(d.getByRole<HTMLButtonElement>('button', { name: 'Konto öffnen' }).disabled).toBe(true);
    await user.type(name, ' alex2 ');
    await expectAccessible();
    emergency.setFailure('openEmergency', 'not-found');
    await user.click(d.getByRole('button', { name: 'Konto öffnen' }));
    expect((await d.findByRole('alert')).textContent).toContain('gehört nicht zum Konto von Alex');
    emergency.setFailure('openEmergency', 'unavailable');
    await user.click(d.getByRole('button', { name: 'Konto öffnen' }));
    await toast('Der Dienst ist gerade nicht erreichbar.');
    emergency.setFailure('openEmergency', null);
    await user.click(d.getByRole('button', { name: 'Konto öffnen' }));
    const choice = await screen.findByRole<HTMLSelectElement>('combobox', { name: 'Konto' });
    expect(emergency.calls).toEqual([['openEmergency', 'r2', 'alex2']]);
    expect(choice.value).toBe('alex');
    await expect(emergency.getEmergency()).rejects.toThrow('locked');
    await expectAccessible();
    emergency.setFailure('switchAccount', 'unavailable');
    await user.selectOptions(choice, 'ich (dein Konto)');
    await toast('Der Dienst ist gerade nicht erreichbar.');
    emergency.setFailure('switchAccount', null);
    await user.selectOptions(choice, 'ich (dein Konto)');
    await waitFor(() => {
      expect(screen.getByRole<HTMLSelectElement>('combobox', { name: 'Konto' }).value).toBe('');
    });
    expect(screen.queryByRole('button', { name: /entfernen/ })).toBeNull();
  });

  it('asks for a new PIN when the TPM keeps the own key', async () => {
    const { user, backend } = await renderApp({ keyStore: 'tpm2', tpm: {} });
    await user.click(screen.getByRole('button', { name: 'Einstellungen' }));
    await screen.findByRole('region', { name: 'Notfallzugang' });
    await user.click(row('Deine Anfrage für das Konto von Alex').getByRole('button', { name: 'Konto öffnen …' }));
    const d = await dialog('Konto von Alex öffnen?');
    await user.type(await d.findByLabelText('Neue PIN'), 'geheim-7');
    expect(d.getByRole<HTMLButtonElement>('button', { name: 'Konto öffnen' }).disabled).toBe(true);
    await user.type(d.getByLabelText('PIN wiederholen'), 'geheim-7');
    await expectAccessible();
    await user.click(d.getByRole('button', { name: 'Konto öffnen' }));
    await waitFor(() => {
      expect((backend.emergency as FakeEmergency).calls).toEqual([['openEmergency', 'r2', 'Alex', 'geheim-7']]);
    });
  });

  it('removes the account of the owner from this device', async () => {
    const { user, emergency } = await open();
    await user.click(row('Deine Anfrage für das Konto von Alex').getByRole('button', { name: 'Konto öffnen …' }));
    await user.click((await dialog('Konto von Alex öffnen?')).getByRole('button', { name: 'Konto öffnen' }));
    await user.click(await screen.findByRole('button', { name: 'Konto von diesem Gerät entfernen …' }));
    await confirm(user, 'Konto von Alex hier entfernen?', 'Entfernen');
    await waitFor(() => {
      expect(screen.queryByRole('combobox', { name: 'Konto' })).toBeNull();
    });
    expect(emergency.calls.at(-1)).toEqual(['removeAccount', 'alex']);
  });

  it('offers the account of the owner while the own one is to be set up', async () => {
    const { user, backend } = await renderApp({ setup: 'new', locked: true }, (b) => {
      (b.emergency as FakeEmergency).accounts = [{ id: 'alex', handle: 'alex2', current: false }];
    });
    const choice = await screen.findByRole<HTMLSelectElement>('combobox', { name: 'Konto' });
    expect(within(choice).getAllByRole('option').map((o) => o.textContent)).toEqual(['Eigenes Konto einrichten', 'alex2']);
    await expectAccessible();
    await user.selectOptions(choice, 'alex2');
    await waitFor(() => {
      expect((backend.emergency as FakeEmergency).calls).toEqual([['switchAccount', 'alex']]);
    });
  });
});

it('shows a failure and is left out where the backend has none', async () => {
  const { user, emergency, unmount } = await open((e) => {
    e.setFailure('getEmergency', 'unavailable');
  });
  expect(card().getByRole('alert')).toBeTruthy();
  emergency.setFailure('getEmergency', null);
  await user.click(card().getByRole('button', { name: 'Erneut versuchen' }));
  expect(await card().findByRole('button', { name: 'Einrichten …' })).toBeTruthy();
  unmount();
  const other = await renderApp({ emergency: false });
  await other.user.click(screen.getByRole('button', { name: 'Einstellungen' }));
  await screen.findByRole('heading', { name: 'Einstellungen' });
  expect(screen.queryByRole('region', { name: 'Notfallzugang' })).toBeNull();
});
