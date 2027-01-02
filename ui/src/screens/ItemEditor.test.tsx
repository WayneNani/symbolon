import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { expectAccessible, findInDom, pending, renderApp } from '../test/helpers';

async function openCreate(prepare?: Parameters<typeof renderApp>[1]) {
  const app = await renderApp({}, prepare);
  await screen.findByRole('button', { name: 'Alle Einträge 14' });
  await app.user.keyboard('{Control>}n{/Control}');
  const dialog = await screen.findByRole('dialog', { name: 'Neuer Eintrag' });
  return { ...app, dialog, form: within(dialog) };
}

async function openEdit(title: RegExp, prepare?: Parameters<typeof renderApp>[1]) {
  const app = await renderApp({}, prepare);
  await app.user.click(await screen.findByRole('button', { name: title }));
  await app.user.click(await screen.findByRole('button', { name: 'Bearbeiten' }));
  const dialog = await screen.findByRole('dialog', { name: /bearbeiten/ });
  return { ...app, dialog, form: within(dialog) };
}

const input = (form: { getByLabelText: (name: string) => HTMLElement }, name: string) =>
  form.getByLabelText(name) as HTMLInputElement;

describe('ItemEditor', () => {
  it('creates a login with a generated password and is accessible', async () => {
    const { user, form, backend } = await openCreate();
    await expectAccessible();
    expect(form.getByRole('radio', { name: 'Login' })).toHaveProperty('checked', true);
    expect(form.queryByRole('radio', { name: 'Datei' })).toBeNull();
    // The browser engine neither remembers nor checks the spelling of a secret, and nothing is prefilled.
    const secret = input(form, 'Passwort');
    expect([secret.autocomplete, secret.getAttribute('spellcheck'), secret.placeholder, secret.value]).toEqual(['off', 'false', '', '']);
    await user.type(input(form, 'Titel'), 'Router');
    await user.type(input(form, 'Benutzername'), 'admin');
    await user.click(form.getByRole('button', { name: 'Passwort generieren' }));
    const password = input(form, 'Passwort');
    await waitFor(() => {
      expect(password.value).not.toBe('');
    });
    const generated = password.value;
    expect(findInDom(generated)).toEqual({ text: false, attribute: false, formValue: true });
    await user.type(input(form, 'Webseite'), 'https://router.example{Enter}{Enter} https://admin.router.example ');
    await user.type(input(form, 'Tags (durch Komma getrennt)'), 'netz, , keller');
    await user.type(input(form, 'Notizen'), '  im Keller  ');
    await user.click(form.getByRole('button', { name: 'Speichern' }));

    expect(await screen.findByRole('heading', { name: 'Router' })).toBeTruthy();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.getByText('https://admin.router.example')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Einträge mit dem Tag „keller“ zeigen' })).toBeTruthy();
    expect(screen.getByText('im Keller')).toBeTruthy();
    const created = (await backend.listItems({ scope: { kind: 'all' }, text: 'router', filter: 'all' }))[0];
    expect(created?.vaultId).toBe('private');
    await user.click(screen.getByRole('button', { name: 'Passwort zeigen' }));
    expect(await screen.findByText(generated)).toBeTruthy();
  });

  it('keeps typed secrets out of attributes and toggles their visibility', async () => {
    const { user, form } = await openCreate();
    const password = input(form, 'Passwort');
    await user.type(password, 'Mein-Geheimnis-1');
    expect(findInDom('Mein-Geheimnis-1')).toEqual({ text: false, attribute: false, formValue: true });
    expect(password.type).toBe('password');
    const show = form.getByRole('button', { name: 'Passwort zeigen' });
    await user.click(show);
    expect(password.type).toBe('text');
    expect(form.getByRole('button', { name: 'Passwort verbergen' }).getAttribute('aria-pressed')).toBe('true');
    expect(findInDom('Mein-Geheimnis-1').attribute).toBe(false);
    await user.click(form.getByRole('button', { name: 'Passwort verbergen' }));
    expect(password.type).toBe('password');
  });

  it('requires a title', async () => {
    const { user, form } = await openCreate();
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    const title = input(form, 'Titel');
    expect(title.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(title.getAttribute('aria-describedby') ?? '')?.textContent).toBe(
      'Bitte einen Titel eingeben.',
    );
    await expectAccessible();
  });

  it('requires a TOTP secret for TOTP items and resets fields on type change', async () => {
    const { user, form } = await openCreate();
    await user.click(form.getByRole('radio', { name: 'Einmalcode' }));
    expect(form.queryByLabelText('Passwort')).toBeNull();
    expect(form.queryByRole('button', { name: 'Feld hinzufügen' })).toBeNull();
    await user.type(input(form, 'Titel'), 'Cloud');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    const totp = input(form, 'Einmalcode-Schlüssel (Base32)');
    expect(totp.getAttribute('aria-invalid')).toBe('true');
    expect(form.getByText('Bitte den Einmalcode-Schlüssel eingeben.')).toBeTruthy();
    await user.type(totp, 'JBSWY3DP');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    expect(await screen.findByRole('heading', { name: 'Cloud' })).toBeTruthy();
    expect(screen.getByText('Einmalcode')).toBeTruthy();
  });

  it('adds and removes fields', async () => {
    const { user, form } = await openCreate();
    await user.click(form.getByRole('radio', { name: 'Notiz' }));
    expect(form.queryByLabelText('Passwort')).toBeNull();
    const kind = form.getByRole('combobox', { name: 'Feldart' });
    await user.selectOptions(kind, 'E-Mail');
    await user.click(form.getByRole('button', { name: 'Feld hinzufügen' }));
    const email = input(form, 'E-Mail');
    expect(email.type).toBe('email');
    await user.selectOptions(kind, 'Telefon');
    await user.click(form.getByRole('button', { name: 'Feld hinzufügen' }));
    expect(input(form, 'Telefon').type).toBe('tel');
    await user.click(form.getByRole('button', { name: 'E-Mail entfernen' }));
    expect(form.queryByLabelText('E-Mail')).toBeNull();
    await user.click(form.getByRole('button', { name: 'Feld hinzufügen' }));
    expect(form.getAllByLabelText('Telefon')).toHaveLength(2);
  });

  it('makes a new SSH key, or takes an existing one', async () => {
    const { user, form, backend } = await openCreate();
    await user.click(form.getByRole('radio', { name: 'SSH-Schlüssel' }));
    expect(form.getByRole('radio', { name: /^Neuen Schlüssel erzeugen/ })).toHaveProperty('checked', true);
    expect(form.queryByLabelText('Notizen')).toBeNull();
    await expectAccessible();
    await user.click(form.getByRole('radio', { name: /^Vorhandenen einfügen/ }));
    expect(form.getByLabelText('Privater Schlüssel')).toBeTruthy();
    expect(form.getByLabelText('Notizen')).toBeTruthy();
    await user.click(form.getByRole('radio', { name: /^Neuen Schlüssel erzeugen/ }));
    await user.selectOptions(form.getByRole('combobox', { name: 'Typ' }), 'RSA 4096, für alte Server');
    await user.type(form.getByRole('textbox', { name: 'Kommentar (freiwillig, ohne Umlaute)' }), 'laptop');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    expect(form.getByText('Bitte einen Titel eingeben.')).toBeTruthy();
    await user.type(input(form, 'Titel'), 'GitHub');
    backend.ssh?.setFailure('generateKey', 'write-lost');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    expect(await form.findByRole('alert')).toBeTruthy();
    expect(form.queryByRole('button', { name: /persönlichen/i })).toBeNull(); // there is no key yet to save elsewhere
    backend.ssh?.setFailure('generateKey', null);
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    expect(await screen.findByRole('heading', { name: 'GitHub' })).toBeTruthy();
    expect(await screen.findByText('ssh-rsa')).toBeTruthy();
  });

  it('creates a note without URLs or TOTP', async () => {
    const { user, form } = await openCreate();
    await user.click(form.getByRole('radio', { name: 'Notiz' }));
    expect(form.queryByLabelText('Webseite')).toBeNull();
    expect(form.queryByLabelText('Einmalcode-Schlüssel (Base32)')).toBeNull();
    await user.type(input(form, 'Titel'), 'Einkauf');
    await user.type(input(form, 'Notizen'), 'Milch');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    expect(await screen.findByRole('heading', { name: 'Einkauf' })).toBeTruthy();
    expect(screen.getByText('Milch')).toBeTruthy();
  });

  it('masks concealed multi-line values', async () => {
    const { user, form } = await openCreate();
    await user.click(form.getByRole('radio', { name: 'SSH-Schlüssel' }));
    await user.click(form.getByRole('radio', { name: /^Vorhandenen einfügen/ }));
    const key = form.getByLabelText('Privater Schlüssel');
    expect(key.tagName).toBe('TEXTAREA');
    expect(key.className).toContain('[-webkit-text-security:disc]');
    await user.click(form.getByRole('button', { name: 'Privater Schlüssel zeigen' }));
    expect(key.className).not.toContain('[-webkit-text-security:disc]');
    const publicKey = form.getByLabelText<HTMLTextAreaElement>('Öffentlicher Schlüssel');
    expect(publicKey.tagName).toBe('TEXTAREA');
    await user.type(publicKey, 'ssh-ed25519 AAAA');
    expect(publicKey.value).toBe('ssh-ed25519 AAAA');
  });

  it('creates in the chosen vault', async () => {
    const { user, form, backend } = await openCreate();
    await user.selectOptions(form.getByRole('combobox', { name: 'Tresor' }), 'Infrastruktur');
    await user.type(input(form, 'Titel'), 'Switch');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await screen.findByRole('heading', { name: 'Switch' });
    const created = await backend.listItems({ scope: { kind: 'vault', vaultId: 'infra' }, text: 'switch', filter: 'all' });
    expect(created).toHaveLength(1);
  });

  it('shows save and generator failures and keeps the dialog open', async () => {
    const { user, form, backend } = await openCreate();
    backend.setFailure('generatePassword', 'unavailable');
    await user.click(form.getByRole('button', { name: 'Passwort generieren' }));
    expect((await form.findByRole('alert')).textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    backend.setFailure('createItem', 'integrity');
    await user.type(input(form, 'Titel'), 'X');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await waitFor(() => {
      expect(form.getByRole('alert').textContent).toContain('Die Prüfung ist fehlgeschlagen.');
    });
    expect(form.getByRole<HTMLButtonElement>('button', { name: 'Speichern' }).disabled).toBe(false);
    await expectAccessible();
  });

  it('disables saving while the backend works', async () => {
    const { user, form, backend } = await openCreate();
    vi.spyOn(backend, 'createItem').mockReturnValue(pending());
    await user.type(input(form, 'Titel'), 'X');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    expect(form.getByRole<HTMLButtonElement>('button', { name: 'Speichert …' }).disabled).toBe(true);
  });

  it('closes with Abbrechen', async () => {
    const { user, form } = await openCreate();
    await user.click(form.getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('edits an item without loading its secrets and keeps them unless replaced', async () => {
    const { user, form } = await openEdit(/^Forgejo Favorit/);
    expect(screen.getByRole('dialog', { name: '„Forgejo“ bearbeiten' })).toBeTruthy();
    expect(form.queryByRole('radio')).toBeNull();
    expect(form.queryByRole('combobox', { name: 'Tresor' })).toBeNull();
    const password = input(form, 'Passwort');
    expect(password.value).toBe('');
    expect(password.placeholder).toBe('Unverändert – zum Ändern neu eingeben');
    expect(input(form, 'Einmalcode-Schlüssel (Base32)').placeholder).toBe('Unverändert – zum Ändern neu eingeben');
    expect(findInDom('Tanne-Fluss-Kompass-81')).toEqual({ text: false, attribute: false, formValue: false });
    expect(input(form, 'Benutzername').value).toBe('alex');
    expect(input(form, 'Webseite').value).toBe('https://git.example.org');
    await expectAccessible();

    await user.clear(input(form, 'Titel'));
    await user.type(input(form, 'Titel'), 'Forgejo (alt)');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    expect(await screen.findByRole('heading', { name: 'Forgejo (alt)' })).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Passwort zeigen' }));
    expect(await screen.findByText('Tanne-Fluss-Kompass-81')).toBeTruthy();

    await user.click(screen.getByRole('button', { name: 'Bearbeiten' }));
    const again = within(await screen.findByRole('dialog', { name: /bearbeiten/ }));
    await user.type(input(again, 'Passwort'), 'Neu-Geheim-2');
    await user.click(again.getByRole('button', { name: 'Speichern' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    await user.click(await screen.findByRole('button', { name: 'Passwort zeigen' }));
    expect(await screen.findByText('Neu-Geheim-2')).toBeTruthy();
  });

  it('accepts a TOTP item with a stored secret', async () => {
    const { user, form } = await openEdit(/^Cloud-Codes/, (backend) => {
      void backend.createItem('private', {
        type: 'totp',
        title: 'Cloud-Codes',
        urls: [],
        fields: [],
        notes: '',
        tags: [],
        signIn: [],
        totpSecret: 'ABC',
      });
    });
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('keeps a tag with a comma while the tags are not edited', async () => {
    const { user, form, backend } = await openEdit(/^Aktenplan/, (b) => {
      void b.createItem('private', { type: 'note', title: 'Aktenplan', urls: [], fields: [], notes: '', tags: ['Kunden, alt', 'büro'], signIn: [], totpSecret: undefined });
    });
    const update = vi.spyOn(backend, 'updateItem');
    await user.type(input(form, 'Titel'), ' 2');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(update.mock.calls[0]?.[1]).toMatchObject({ title: 'Aktenplan 2', tags: ['Kunden, alt', 'büro'] });
  });

  it('keeps a tag with a comma when another tag is added', async () => {
    const { user, form, backend } = await openEdit(/^Aktenplan/, (b) => {
      void b.createItem('private', { type: 'note', title: 'Aktenplan', urls: [], fields: [], notes: '', tags: ['Kunden, alt', 'büro'], signIn: [], totpSecret: undefined });
    });
    const update = vi.spyOn(backend, 'updateItem');
    await user.type(input(form, 'Tags (durch Komma getrennt)'), ', neu');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(update.mock.calls[0]?.[1]).toMatchObject({ tags: ['Kunden, alt', 'büro', 'neu'] });
  });

  it('keeps title, URLs and notes while they are not edited, and trims them when they are', async () => {
    const stored = { title: 'Router', urls: [' https://a.example ', 'https://b.example\nzweite Zeile'], notes: '  eingerückt\r\n\tTab \n\n' };
    const { user, form, backend } = await openEdit(/Router/, (b) => {
      void b.createItem('private', { type: 'login', fields: [], tags: ['alt'], signIn: [], totpSecret: undefined, ...stored });
    });
    const update = vi.spyOn(backend, 'updateItem').mockRejectedValue(new Error('invalid')); // the dialog stays open
    const saved = async () => {
      const n = update.mock.calls.length;
      await user.click(form.getByRole('button', { name: 'Speichern' }));
      await waitFor(() => {
        expect(update).toHaveBeenCalledTimes(n + 1);
      });
      await form.findByRole('alert');
      return update.mock.calls[n]?.[1];
    };
    await user.type(input(form, 'Tags (durch Komma getrennt)'), ', neu');
    expect(await saved()).toMatchObject({ ...stored, tags: ['alt', 'neu'] });
    const notes = form.getByLabelText<HTMLTextAreaElement>('Notizen');
    await user.type(notes, 'Ende ');
    expect(await saved()).toMatchObject({ title: stored.title, urls: stored.urls, notes: 'eingerückt\n\tTab \n\nEnde' });
    await user.type(input(form, 'Titel'), ' 2 ');
    expect(await saved()).toMatchObject({ title: 'Router 2', urls: stored.urls });
    await user.type(form.getByLabelText('Webseite'), ' ');
    expect(await saved()).toMatchObject({ urls: ['https://a.example', 'https://b.example', 'zweite Zeile'] });
  });

  it('keeps the URLs of an item whose type shows none', async () => {
    const { user, form, backend } = await openEdit(/^Merkzettel/, (b) => {
      void b.createItem('private', { type: 'note', title: 'Merkzettel', urls: ['https://a.example'], fields: [], notes: '', tags: [], signIn: [], totpSecret: undefined });
    });
    const update = vi.spyOn(backend, 'updateItem');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await waitFor(() => {
      expect(update).toHaveBeenCalled();
    });
    expect(update.mock.calls[0]?.[1].urls).toEqual(['https://a.example']);
    expect(update.mock.calls[0]?.[1].versions).toBe(1); // what the editor showed (04 IT-18)
  });

  it('saves edited tags and changes only the field that was typed in', async () => {
    const { user, form, backend } = await openEdit(/^Aktenplan/, (b) => {
      const text = (label: string, value: string) => ({ id: null, kind: 'text' as const, label, value });
      void b.createItem('private', { type: 'note', title: 'Aktenplan', urls: [], fields: [text('Eins', 'a'), text('Zwei', 'b')], notes: '', tags: ['alt', 'büro'], signIn: [], totpSecret: undefined });
    });
    expect(form.queryByRole('button', { name: /erzeugen/ })).toBeNull(); // only passwords are generated
    const update = vi.spyOn(backend, 'updateItem');
    await user.type(input(form, 'Zwei'), 'c');
    const tags = input(form, 'Tags (durch Komma getrennt)');
    expect(tags.value).toBe('alt, büro');
    await user.type(tags, ' ,neu ');
    await user.type(input(form, 'Titel'), ' ');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    const draft = update.mock.calls[0]?.[1];
    expect(draft).toMatchObject({ title: 'Aktenplan', tags: ['alt', 'büro', 'neu'] });
    expect(draft?.fields.map((f) => f.value)).toEqual(['a', 'bc']);
  });

  it('offers the personal vault, only on request, when the vault takes no changes any more', async () => {
    const { user, form, backend } = await openEdit(/^Forgejo Favorit/);
    const copy = vi.spyOn(backend, 'saveToPersonal');
    backend.setFailure('updateItem', 'unavailable');
    await user.type(input(form, 'Titel'), ' neu');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    expect((await form.findByRole('alert')).textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    const name = 'Als neuen Eintrag im persönlichen Tresor speichern';
    expect(form.queryByRole('button', { name })).toBeNull();
    backend.setFailure('updateItem', 'write-lost');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await user.type(input(form, 'Passwort'), 'Nach-dem-Fehler-3'); // the input after the failure counts
    await user.click(await form.findByRole('button', { name: 'Speichern' }));
    expect((await form.findByRole('alert')).textContent).toContain('Es wurde nichts gespeichert.');
    expect(input(form, 'Titel').value).toBe('Forgejo neu');
    expect(input(form, 'Passwort').value).toBe('Nach-dem-Fehler-3');
    expect(copy).not.toHaveBeenCalled();
    await expectAccessible();
    await user.click(form.getByRole('button', { name }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(copy).toHaveBeenCalledTimes(1);
    expect(await screen.findByRole('heading', { name: 'Forgejo neu' })).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Passwort zeigen' }));
    expect(await screen.findByText('Nach-dem-Fehler-3')).toBeTruthy();
    const found = await backend.listItems({ scope: { kind: 'all' }, text: 'forgejo', filter: 'all' });
    expect(found.map((i) => i.title).sort()).toEqual(['Forgejo', 'Forgejo Runner Token', 'Forgejo neu']);
  });

  it('closes and says so when a change is saved but not read back yet', async () => {
    const { user, form, backend } = await openEdit(/^Forgejo Favorit/);
    const copy = vi.spyOn(backend, 'saveToPersonal');
    const list = vi.spyOn(backend, 'listItems');
    backend.setFailure('updateItem', 'write-lost');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await form.findByRole('button', { name: /im persönlichen Tresor/ });
    list.mockClear();
    backend.setFailure('updateItem', 'saved-unread');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull(); // no input to save again, no offer of another vault
    });
    expect(await screen.findByText(/Die Änderung ist gespeichert, aber noch nicht zurückgelesen\./)).toBeTruthy();
    expect(copy).not.toHaveBeenCalled();
    expect(list).toHaveBeenCalled();
  });

  it('says that attachments stay behind and that an org may forbid copies', async () => {
    const { user, form, backend } = await openEdit(/^Backup-Schlüssel/);
    backend.setFailure('updateItem', 'write-lost');
    backend.setFailure('saveToPersonal', 'unavailable');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    expect(await form.findByText(/Anhänge des Eintrags werden dabei nicht kopiert\./)).toBeTruthy();
    await user.click(form.getByRole('button', { name: 'Als neuen Eintrag im persönlichen Tresor speichern' }));
    await waitFor(() => {
      expect(form.getByRole('alert').textContent).toBe('Der Dienst ist gerade nicht erreichbar.');
    });
    backend.setFailure('saveToPersonal', 'no-copies'); // the offer stood after the first failure
    await user.click(form.getByRole('button', { name: 'Als neuen Eintrag im persönlichen Tresor speichern' }));
    await waitFor(() => {
      expect(form.getByRole('alert').textContent).toContain('Die Organisation erlaubt keine Kopien');
    });
    expect(form.queryByRole('button', { name: /im persönlichen Tresor/ })).toBeNull();
  });

  it('keeps the chosen vault when a new item no longer goes there', async () => {
    const { user, form, backend } = await openCreate();
    const copy = vi.spyOn(backend, 'saveToPersonal');
    backend.setFailure('createItem', 'write-lost');
    const vault = form.getByRole<HTMLSelectElement>('combobox', { name: 'Tresor' });
    const other = [...vault.options].map((o) => o.value).find((v) => v !== vault.value) ?? '';
    await user.selectOptions(vault, other);
    await user.type(input(form, 'Titel'), 'Router');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    await user.click(await form.findByRole('button', { name: 'Als neuen Eintrag im persönlichen Tresor speichern' }));
    expect(vault.value).toBe(other);
    expect(copy.mock.calls[0]?.[0]).toBeNull();
    expect(await screen.findByRole('heading', { name: 'Router' })).toBeTruthy();
  });

  it('edits file items without fields or URLs', async () => {
    const { form } = await openEdit(/^Backup-Schlüssel/);
    expect(form.queryByRole('button', { name: 'Feld hinzufügen' })).toBeNull();
    expect(form.queryByLabelText('Webseite')).toBeNull();
    expect(form.queryByLabelText('Einmalcode-Schlüssel (Base32)')).toBeNull();
  });

  it('reports update failures', async () => {
    const { user, form, backend } = await openEdit(/^Hypervisor/);
    backend.setFailure('updateItem', 'invalid');
    await user.click(form.getByRole('button', { name: 'Speichern' }));
    expect((await form.findByRole('alert')).textContent).toBe('Die Eingaben sind unvollständig oder ungültig.');
  });
});
