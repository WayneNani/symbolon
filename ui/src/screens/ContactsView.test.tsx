import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { FakeBackend } from '../backend/fake';
import { FakeContacts } from '../backend/fake-contacts';
import { expectAccessible, renderApp, renderWithBackend } from '../test/helpers';
import { ContactsSection, ContactsView } from './ContactsView';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const view = () => within(screen.getByRole('region', { name: 'Kontakte' }));
const JONAS = '40597 58940 15249 82686 84321 88918 40987 75866 76579 56159 14037 04290';

async function openView(options: Parameters<typeof renderApp>[0] = {}) {
  const app = await renderApp(options);
  await app.user.click(nav().getByRole('button', { name: 'Kontakte' }));
  await screen.findByRole('heading', { name: 'Kontakte', level: 2 });
  return { ...app, contacts: app.backend.contacts as FakeContacts };
}

describe('ContactsView', () => {
  it('verifies a contact with the number the contact reads out', async () => {
    const { user } = await openView();
    expect(await view().findByText('Mara')).toBeTruthy();
    expect(view().queryByText('Wird geladen …')).toBeNull();
    expect(view().queryByText(/Noch keine Kontakte/)).toBeNull();
    expect(view().getByText(/^Geprüft am \d+\.\d+\.\d+/)).toBeTruthy();
    expect(view().getByText('nur gesehen')).toBeTruthy();
    await expectAccessible();
    const jonas = view().getByText('Jonas').closest('li')!;
    await user.click(within(jonas).getByRole('button', { name: 'Prüfen' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Sicherheitsnummer mit Jonas' }));
    expect(dialog.getByLabelText('Eure Sicherheitsnummer').textContent).toBe(JONAS.replace(/ /g, ''));
    expect(dialog.getByText('40597')).toBeTruthy();
    const submit = dialog.getByRole('button', { name: 'Bestätigen' });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await expectAccessible();
    const input = dialog.getByLabelText('Nummer, die Jonas dir vorliest');
    await user.type(input, '40597 58940');
    await user.click(submit);
    expect(await dialog.findByRole('alert')).toBeTruthy();
    expect(dialog.getByRole('alert').textContent).toMatch(/stimmen nicht überein/);
    await user.clear(input);
    expect(dialog.queryByRole('alert')).toBeNull();
    await user.type(input, JONAS.replace(/ /g, ''));
    await user.click(submit);
    expect(await screen.findByText('Jonas ist geprüft.')).toBeTruthy();
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    await waitFor(() => {
      expect(within(view().getByText('Jonas').closest('li')!).getByRole('button', { name: 'Nummer zeigen' })).toBeTruthy();
    });
  });

  it('adds a contact and shows its number', async () => {
    const { user, contacts } = await openView();
    await user.click(view().getByRole('button', { name: 'Neuer Kontakt' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Neuer Kontakt' }));
    const input = dialog.getByLabelText('Kontoname auf deinem Server');
    const submit = dialog.getByRole('button', { name: 'Hinzufügen' });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await expectAccessible();
    await user.type(input, 'niemand');
    await user.click(submit);
    expect((await dialog.findByRole('alert')).textContent).toMatch(/^„niemand“ lässt sich nicht hinzufügen/);
    contacts.fail = 'key-changed';
    await user.click(submit);
    await waitFor(() => {
      expect(dialog.getByRole('alert').textContent).toMatch(/anderen Schlüssel/);
    });
    contacts.fail = 'name-taken';
    await user.click(submit);
    await waitFor(() => {
      expect(dialog.getByRole('alert').textContent).toMatch(/Kontakt „niemand“, aber der Server nennt .* ein anderes Konto/);
    });
    await user.clear(input);
    expect(dialog.queryByRole('alert')).toBeNull();
    await user.type(input, ' robin ');
    contacts.fail = 'unavailable';
    await user.click(submit);
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    await user.click(submit);
    await screen.findByRole('dialog', { name: 'Sicherheitsnummer mit robin' });
    await user.keyboard('{Escape}');
    expect(await view().findByText('robin')).toBeTruthy();
    await user.click(view().getByRole('button', { name: 'Neuer Kontakt' }));
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('shows the number of a verified contact and closes', async () => {
    const { user } = await openView();
    const mara = (await view().findByText('Mara')).closest('li')!;
    await user.click(within(mara).getByRole('button', { name: 'Nummer zeigen' }));
    const dialog = within(await screen.findByRole('dialog'));
    expect(dialog.getByText(/schon mit dem Kontakt verglichen/)).toBeTruthy();
    expect(dialog.queryByRole('textbox')).toBeNull();
    await user.click(dialog.getByRole('button', { name: 'Schließen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('cancels, reports other failures and an empty list', async () => {
    const { user, contacts } = await openView();
    const lea = (await view().findByText('Lea')).closest('li')!;
    await user.click(within(lea).getByRole('button', { name: 'Prüfen' }));
    let dialog = within(await screen.findByRole('dialog'));
    await user.click(dialog.getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    await user.click(within(lea).getByRole('button', { name: 'Prüfen' }));
    dialog = within(await screen.findByRole('dialog'));
    await user.type(dialog.getByRole('textbox'), '1');
    contacts.fail = 'unavailable';
    await user.click(dialog.getByRole('button', { name: 'Bestätigen' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    expect(dialog.queryByRole('alert')).toBeNull();
    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('checks a contact at the server', async () => {
    const { user, contacts } = await openView();
    const mara = (await view().findByText('Mara')).closest('li')!;
    await user.click(within(mara).getByRole('button', { name: 'Nummer zeigen' }));
    let dialog = within(await screen.findByRole('dialog'));
    contacts.fail = 'unavailable';
    await user.click(dialog.getByRole('button', { name: 'Beim Server prüfen' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    await user.click(dialog.getByRole('button', { name: 'Beim Server prüfen' }));
    expect((await dialog.findByRole('status')).textContent).toMatch(/so, wie dieses Gerät es kennt/);
    await expectAccessible();
    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    await user.click(within(mara).getByRole('button', { name: 'Nummer zeigen' }));
    dialog = within(await screen.findByRole('dialog'));
    expect(dialog.getByRole('button', { name: 'Beim Server prüfen' })).toBeTruthy(); // a new check each time
  });

  it('re-pins a changed key only with the number the contact reads out', async () => {
    const { user, contacts } = await openView();
    const served = '11111 22222 33333 44444 55555 66666 77777 88888 99999 00000 11111 22222';
    contacts.checks.set('a3', { status: 'key-changed', servedSafetyNumber: served, fork: null });
    const jonas = (await view().findByText('Jonas')).closest('li')!;
    await user.click(within(jonas).getByRole('button', { name: 'Prüfen' }));
    const dialog = within(await screen.findByRole('dialog'));
    await user.click(dialog.getByRole('button', { name: 'Beim Server prüfen' }));
    expect((await dialog.findByText(/einen anderen Schlüssel/)).textContent).toMatch(/Jonas/);
    expect(dialog.queryByText(/so, wie dieses Gerät es kennt/)).toBeNull();
    expect(dialog.queryByRole('button', { name: 'Beim Server prüfen' })).toBeNull();
    expect(dialog.getByLabelText('Sicherheitsnummer des Servers').textContent).toBe(served.replace(/ /g, ''));
    await expectAccessible();
    const input = dialog.getAllByLabelText('Nummer, die Jonas dir vorliest').at(-1)!;
    const submit = dialog.getByRole('button', { name: 'Neu anpinnen' });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.type(input, JONAS);
    await user.click(submit);
    expect(await dialog.findByText(/stimmen nicht überein/)).toBeTruthy();
    await user.clear(input);
    expect(dialog.queryByText(/stimmen nicht überein/)).toBeNull();
    await user.type(input, '1');
    contacts.fail = 'unavailable';
    await user.click(submit);
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    await user.clear(input);
    await user.type(input, served);
    await user.click(submit);
    expect(await screen.findByText('Jonas ist neu angepinnt und geprüft.')).toBeTruthy();
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    // What was typed for one contact is not there for the next one.
    const lea = view().getByText('Lea').closest('li')!;
    await user.click(within(lea).getByRole('button', { name: 'Prüfen' }));
    expect(within(await screen.findByRole('dialog')).getByRole<HTMLInputElement>('textbox').value).toBe('');
  });

  it('offers the re-pin for a fork the device cannot compare', async () => {
    const { user, contacts } = await openView();
    contacts.checks.set('a4', { status: 'uncomparable', servedSafetyNumber: '80785 35436 73497 15762 51468 52065 76041 63191 07360 79982 03937 98099', fork: null });
    const lea = (await view().findByText('Lea')).closest('li')!;
    await user.click(within(lea).getByRole('button', { name: 'Prüfen' }));
    const dialog = within(await screen.findByRole('dialog'));
    await user.click(dialog.getByRole('button', { name: 'Beim Server prüfen' }));
    expect(await dialog.findByText(/kann den Fork nicht vergleichen/)).toBeTruthy();
    expect(dialog.getByRole('button', { name: 'Neu anpinnen' })).toBeTruthy();
  });

  it('moves the pin of a forked contact only to the resolution it showed', async () => {
    const { user, contacts } = await openView();
    const head = { seq: 9, hash: 'ab'.repeat(32) };
    const fork = { seq: 7, ownType: 'add-credential', servedType: 'remove-authority', ownHead: head, servedHead: head };
    contacts.checks.set('a2', { status: 'forked', servedSafetyNumber: null, fork: { ...fork, resolution: null } });
    const mara = (await view().findByText('Mara')).closest('li')!;
    await user.click(within(mara).getByRole('button', { name: 'Nummer zeigen' }));
    let dialog = within(await screen.findByRole('dialog'));
    await user.click(dialog.getByRole('button', { name: 'Beim Server prüfen' }));
    expect((await dialog.findByText(/ab Eintrag 7 gegabelt/)).textContent).toMatch(/Mara/);
    expect(dialog.queryByText(/so, wie dieses Gerät es kennt/)).toBeNull();
    expect(dialog.getByText(/keine gültige Auflösung/)).toBeTruthy();
    expect(dialog.queryByRole('button', { name: 'Pin umsetzen' })).toBeNull();
    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });

    const resolution = { seq: 8, hash: 'cd'.repeat(32) };
    contacts.checks.set('a2', { status: 'forked', servedSafetyNumber: null, fork: { ...fork, resolution } });
    await user.click(within(mara).getByRole('button', { name: 'Nummer zeigen' }));
    dialog = within(await screen.findByRole('dialog'));
    await user.click(dialog.getByRole('button', { name: 'Beim Server prüfen' }));
    expect((await dialog.findByText(/Eintrag 8, cdcdcdcdcdcdcdcd/)).textContent).toMatch(/persönlich oder in einem Anruf/);
    await expectAccessible();
    contacts.fail = 'integrity';
    await user.click(dialog.getByRole('button', { name: 'Pin umsetzen' }));
    expect(await dialog.findByRole('button', { name: 'Beim Server prüfen' })).toBeTruthy(); // the check starts over
    expect(screen.getAllByRole('status').at(-1)?.textContent).not.toBe('');
    await user.click(dialog.getByRole('button', { name: 'Beim Server prüfen' }));
    await user.click(await dialog.findByRole('button', { name: 'Pin umsetzen' }));
    expect(await screen.findByText('Der Pin von Mara steht auf der Auflösung.')).toBeTruthy();
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('says when there are no contacts, reports a failing list and is absent without the backend', async () => {
    const backend = new FakeBackend({ locked: false });
    (backend.contacts as FakeContacts).fail = 'unavailable';
    renderWithBackend(<ContactsSection />, backend);
    expect(screen.getByText('Wird geladen …')).toBeTruthy();
    expect(screen.queryByRole('button', { name: /erneut/i })).toBeNull();
    expect(await screen.findByRole('button', { name: /erneut/i })).toBeTruthy();
    expect(screen.queryByText('Wird geladen …')).toBeNull();
    const empty = new FakeBackend({ locked: false });
    await empty.contacts!.verifyContact('a3', JONAS); // the fake accepts the number
    await expect(empty.contacts!.verifyContact('nobody', JONAS)).rejects.toMatchObject({ code: 'not-found' });
    await expect(empty.contacts!.checkContact('nobody')).rejects.toMatchObject({ code: 'not-found' });
    await expect(empty.contacts!.acceptKeyChange('a3', JONAS)).rejects.toMatchObject({ code: 'invalid' });
    await expect(empty.contacts!.acceptContactResolution('a3', 'x')).rejects.toMatchObject({ code: 'integrity' });
    const head = { seq: 1, hash: 'h' };
    (empty.contacts as FakeContacts).checks.set('a3', {
      status: 'forked',
      servedSafetyNumber: null,
      fork: { seq: 1, ownType: 'a', servedType: null, ownHead: head, servedHead: head, resolution: head },
    });
    await expect(empty.contacts!.acceptContactResolution('a3', 'x')).rejects.toMatchObject({ code: 'invalid' });
    await empty.lock();
    await expect(empty.contacts!.listContacts()).rejects.toMatchObject({ code: 'locked' });
    renderWithBackend(<ContactsView contacts={new FakeContacts([], () => false, Date.now)} />);
    expect((await screen.findByText(/Noch keine Kontakte/)).closest('section')!.querySelector('ul')).toBeNull();
    const without = new FakeBackend({ locked: false, contacts: false });
    const { container } = renderWithBackend(<ContactsSection />, without);
    expect(container.textContent).toBe('');
  });
});
