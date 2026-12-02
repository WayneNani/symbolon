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
    expect(view().getByText(/^Geprüft am/)).toBeTruthy();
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

  it('says when there are no contacts, reports a failing list and is absent without the backend', async () => {
    const backend = new FakeBackend({ locked: false });
    (backend.contacts as FakeContacts).fail = 'unavailable';
    renderWithBackend(<ContactsSection />, backend);
    expect(await screen.findByRole('button', { name: /erneut/i })).toBeTruthy();
    const empty = new FakeBackend({ locked: false });
    await empty.contacts!.verifyContact('a3', JONAS); // the fake accepts the number
    await expect(empty.contacts!.verifyContact('nobody', JONAS)).rejects.toMatchObject({ code: 'not-found' });
    await empty.lock();
    await expect(empty.contacts!.listContacts()).rejects.toMatchObject({ code: 'locked' });
    renderWithBackend(<ContactsView contacts={new FakeContacts([], () => false, Date.now)} />);
    expect(await screen.findByText(/Noch keine Kontakte/)).toBeTruthy();
    const without = new FakeBackend({ locked: false, contacts: false });
    const { container } = renderWithBackend(<ContactsSection />, without);
    expect(container.textContent).toBe('');
  });
});
