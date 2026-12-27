import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { fakeItem, sampleData } from '../backend/sample';
import { expectAccessible, renderApp } from '../test/helpers';

/** The sample data and logins with the given tags. */
function tagged(...tags: string[][]) {
  const now = Date.now();
  const data = sampleData(now);
  tags.forEach((own, i) => {
    data.items.push(fakeItem({ id: `t${String(i)}`, vaultId: 'private', type: 'login', title: `Login ${String(i)}`, subtitle: '', tags: own }, now));
  });
  return data;
}

const tagButtons = () => within(screen.getByRole('list', { name: 'Tags' })).getAllByRole('button').map((b) => b.textContent);

describe('Tags', () => {
  it('shows the most used in the sidebar, the others on request, and lists the items of one', async () => {
    const { user } = await renderApp({ data: tagged(['g', 'a', 'b', 'c', 'd', 'e', 'f'], ['g']) });
    await screen.findByRole('heading', { name: 'Tags' });
    expect(tagButtons()).toHaveLength(6);
    expect(tagButtons()[0]).toBe('#g 2');
    await user.click(screen.getByRole('button', { name: /^Alle \d+ zeigen$/ }));
    expect(tagButtons().length).toBeGreaterThan(6);
    await expectAccessible();
    await user.click(screen.getByRole('button', { name: 'Weniger zeigen' }));
    expect(tagButtons()).toHaveLength(6);
    await user.click(screen.getByRole('button', { name: 'g 2' }));
    expect(await screen.findByRole('heading', { name: '# g' })).toBeTruthy();
    await waitFor(() => {
      expect(within(screen.getByRole('region', { name: '# g' })).getAllByText(/^Login \d$/)).toHaveLength(2);
    });
  });

  it('leads from an item to the others with its tag', async () => {
    const { user } = await renderApp({ data: tagged(['privat'], ['privat', 'x']) });
    await user.type(screen.getByRole('searchbox'), 'Login 1');
    await user.click(await screen.findByRole('button', { name: /^Login 1/ }));
    await user.click(await screen.findByRole('button', { name: 'Einträge mit dem Tag „privat“ zeigen' }));
    expect(await screen.findByRole('heading', { name: '# privat' })).toBeTruthy();
    expect(await screen.findByRole('button', { name: /^Login 0/ })).toBeTruthy(); // the search does not narrow it
  });

  it('suggests tags in the editor', async () => {
    const { user, backend } = await renderApp({ data: tagged(['Arbeit'], ['Arbeit', 'Server']) });
    await user.click(await screen.findByRole('button', { name: /^Login 0/ }));
    await user.click(await screen.findByRole('button', { name: 'Bearbeiten' }));
    const form = within(await screen.findByRole('dialog'));
    await user.type(form.getByLabelText('Tags (durch Komma getrennt)'), ', serv');
    await user.click(within(form.getByRole('list', { name: 'Vorhandene Tags' })).getByRole('button', { name: 'Server' }));
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await waitFor(async () => {
      expect((await backend.getItem('t0')).tags).toEqual(['Arbeit', 'Server']);
    });
  });
});

describe('Ways to sign in of an item', () => {
  it('shows those in the item and the documented ones, and leads to the place', async () => {
    const { user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: /^Bank/ }));
    const row = (await screen.findByText('Anmeldewege')).parentElement as HTMLElement;
    expect(within(row).getAllByRole('listitem').map((li) => li.textContent)).toEqual([
      'Einmalcode in Symbolon',
      'Passkey in Symbolon',
      'Passkey, ohne PasswortYubiKey A',
      'SMS oder AnrufHandyschwach',
    ]);
    const scrolled = vi.spyOn(Element.prototype, 'scrollIntoView');
    await user.click(within(row).getByRole('button', { name: 'Alle Konten an „Handy“ zeigen' }));
    const open = () => Array.from(document.querySelectorAll('details[open] summary b')).map((b) => b.textContent);
    await waitFor(() => {
      expect(open()).toEqual(['Handy']);
    });
    expect(scrolled).toHaveBeenCalled();
    scrolled.mockRestore();
    // From the sidebar the security view shows no place open.
    await user.click(screen.getByRole('button', { name: /^Alle Einträge/ }));
    await user.click(screen.getByRole('button', { name: /^Sicherheit/ }));
    await screen.findByText('YubiKey A');
    expect(open()).toEqual([]);
  });

  it('are edited in logins only, with the known places to choose from, and appear in the history', async () => {
    const { user, backend } = await renderApp();
    await user.click(await screen.findByRole('button', { name: /^Mail/ }));
    await user.click(await screen.findByRole('button', { name: 'Bearbeiten' }));
    const form = within(await screen.findByRole('dialog'));
    await user.click(form.getByRole('button', { name: 'Anmeldeweg hinzufügen' }));
    await user.selectOptions(form.getByRole('combobox', { name: 'Anmeldeweg 2' }), 'Push-App');
    await user.selectOptions(form.getByRole('combobox', { name: 'Wo liegt Anmeldeweg 2?' }), 'Handy');
    await expectAccessible();
    await user.click(form.getByRole('button', { name: 'Anmeldeweg hinzufügen' }));
    await user.click(form.getByRole('button', { name: 'Anmeldeweg 1 entfernen' }));
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await waitFor(async () => {
      expect((await backend.getItem('mail')).signIn).toEqual([{ kind: 'push', where: 'Handy' }, { kind: 'security-key', where: '' }]);
    });
    await user.click(await screen.findByRole('button', { name: /^Verlauf/ }));
    const history = within(await screen.findByRole('dialog'));
    expect(await history.findByText('Anmeldeweg')).toBeTruthy();
    await user.click(history.getByRole('button', { name: /Version 1/ }));
    expect(await history.findByText('Push-App')).toBeTruthy();
  });

  it('take a new place, which the next way can choose', async () => {
    const { user, backend } = await renderApp();
    await user.click(await screen.findByRole('button', { name: /^Mail/ }));
    await user.click(await screen.findByRole('button', { name: 'Bearbeiten' }));
    const form = within(await screen.findByRole('dialog'));
    const where = (n: number) => form.getByLabelText<HTMLSelectElement>(`Wo liegt Anmeldeweg ${String(n)}?`);
    await user.click(form.getByRole('button', { name: 'Anmeldeweg hinzufügen' }));
    await user.selectOptions(where(2), 'Neuer Ort …');
    expect(document.activeElement).toBe(where(2));
    await expectAccessible();
    await user.keyboard('YubiKey X');
    // A typing error is corrected by choosing "new" again: the name is there, selected.
    await user.click(form.getByLabelText('Titel'));
    expect(where(2).selectedOptions[0]?.text).toBe('YubiKey X');
    await user.selectOptions(where(2), 'Neuer Ort …');
    await user.keyboard('YubiKey C');
    await user.click(form.getByRole('button', { name: 'Anmeldeweg hinzufügen' }));
    await user.selectOptions(where(3), 'YubiKey C');
    expect(Array.from(where(3).options).map((option) => option.text)).toEqual([
      'Ohne Ort', 'Handy', 'Postfach', 'YubiKey A', 'YubiKey B', 'YubiKey C', 'Neuer Ort …',
    ]);
    // Nothing typed: the list is back.
    await user.click(form.getByRole('button', { name: 'Anmeldeweg hinzufügen' }));
    await user.selectOptions(where(4), 'Neuer Ort …');
    await user.tab();
    expect(where(4).value).toBe('');
    await user.selectOptions(form.getByRole('combobox', { name: 'Anmeldeweg 3' }), 'Passkey, ohne Passwort');
    await user.click(form.getByRole('button', { name: 'Anmeldeweg 4 entfernen' }));
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await waitFor(async () => {
      expect((await backend.getItem('mail')).signIn).toEqual([
        { kind: 'passkey', where: 'YubiKey A' }, { kind: 'security-key', where: 'YubiKey C' }, { kind: 'passkey', where: 'YubiKey C' },
      ]);
    });
  });

  it('are found by their place, in any case, and one place in two spellings is one', async () => {
    const data = tagged([], []);
    data.items.at(-1)!.detail.signIn = [{ kind: 'push', where: 'yubikey b' }];
    const { user } = await renderApp({ data });
    await user.type(screen.getByRole('searchbox'), 'YUBIKEY B');
    await user.click(await screen.findByRole('button', { name: /^Login 1/ }));
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: /^Login 0/ })).toBeNull();
    });
    await user.click(await screen.findByRole('button', { name: 'Alle Konten an „yubikey b“ zeigen' }));
    await waitFor(() => {
      expect(document.querySelector('details[open] summary')?.textContent).toBe('YubiKey B 2 Konten bei 1 der einzige Weg');
    });
  });

  it('are gone from the draft when the type changes, and take the first place as text', async () => {
    const data = sampleData(Date.now());
    data.items = data.items.map((item) => ({ ...item, detail: { ...item.detail, signIn: [] } }));
    const { user, backend } = await renderApp({ data });
    await user.keyboard('{Control>}n{/Control}');
    const form = within(await screen.findByRole('dialog', { name: 'Neuer Eintrag' }));
    await user.click(form.getByRole('button', { name: 'Anmeldeweg hinzufügen' }));
    await user.type(form.getByRole('textbox', { name: 'Wo liegt Anmeldeweg 1?' }), 'YubiKey A');
    await user.tab();
    expect(form.getByRole('textbox', { name: 'Wo liegt Anmeldeweg 1?' })).toHaveProperty('value', 'YubiKey A');
    await user.click(form.getByRole('radio', { name: 'Notiz' }));
    expect(form.queryByText('Anmeldewege')).toBeNull();
    await user.type(form.getByLabelText('Titel'), 'Zettel');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await screen.findByRole('heading', { name: 'Zettel' });
    const [created] = await backend.listItems({ scope: { kind: 'all' }, text: 'zettel', filter: 'all' });
    expect((await backend.getItem(created!.id)).signIn).toEqual([]);
  });
});
