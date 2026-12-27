import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { FakeBackend } from '../backend/fake';
import type { FakeImport, FakeImportFile } from '../backend/fake-import';
import { expectAccessible, findInDom, renderApp, renderWithBackend } from '../test/helpers';
import { ImportSection } from './ImportView';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const view = () => within(screen.getByRole('region', { name: 'Importieren' }));

async function openView(file: FakeImportFile | null = null) {
  const app = await renderApp({}, (backend) => {
    if (file !== null) {
      (backend.importer as FakeImport).next = file;
    }
  });
  await app.user.click(nav().getByRole('button', { name: 'Importieren' }));
  await screen.findByRole('heading', { name: 'Importieren', level: 2 });
  return { ...app, importer: app.backend.importer as FakeImport };
}

describe('ImportView', () => {
  it('imports a KeePass file after its password and shows the summary', async () => {
    const { user, backend } = await openView();
    await user.click(view().getByRole('button', { name: 'Datei auswählen …' }));
    expect(await view().findByText('Passwoerter.kdbx')).toBeTruthy();
    expect(view().getByRole('option', { name: 'Erkannt: KeePass (KDBX)' })).toBeTruthy();
    await expectAccessible();
    await user.click(view().getByRole('button', { name: 'Vorschau' }));
    const pw = await view().findByLabelText('Passwort der Datei');
    expect(view().queryByRole('alert')).toBeNull();
    await user.type(pw, 'falsch');
    await user.click(view().getByRole('button', { name: 'Öffnen' }));
    expect(await view().findByText('Das Passwort öffnet die Datei nicht.')).toBeTruthy();
    await user.clear(pw);
    await user.type(pw, 'kiefer');
    await user.click(view().getByRole('button', { name: 'Öffnen' }));
    expect(await view().findByRole('heading', { name: 'Zusammenfassung' })).toBeTruthy();
    expect(view().getByText(/3 Einträge werden importiert/)).toBeTruthy();
    expect(view().getByText(/mit 1 Anhang/)).toBeTruthy();
    expect(view().getByText('Login: 2')).toBeTruthy();
    expect(view().getByText('Mail')).toBeTruthy(); // already in the vault
    expect(view().getByText('SSH-Schlüssel: 1')).toBeTruthy();
    expect(view().getByText('Alter Zugang – im Papierkorb oder gelöscht')).toBeTruthy();
    expect(view().getByText(/^Server \(SSH\) – KeeAgent lud/)).toBeTruthy();
    expect(view().getByText(/Abschottung des Lese-Prozesses: namespaces/)).toBeTruthy();
    expect(findInDom('kiefer').text).toBe(false);
    await expectAccessible();
    await user.click(view().getByRole('button', { name: 'Importieren' }));
    expect(await view().findByText('3 Einträge importiert.')).toBeTruthy();
    expect((await backend.listItems({ scope: { kind: 'all' }, text: 'Router', filter: 'all' })).length).toBe(1);
    await user.click(view().getByRole('button', { name: 'Weitere Datei importieren' }));
    expect(view().getByRole('button', { name: 'Datei auswählen …' })).toBeTruthy();
  });

  it('asks for the export code of a Symbolon export, confirms a costly key derivation and skips duplicates', async () => {
    const { user, importer } = await openView({
      name: 'export.symbolon',
      format: 'symbolon',
      password: 'code',
      kdf: { kind: 'argon2id', iterations: 100, memoryMiB: 1024, parallelism: 4 },
      titles: ['Bank', 'Neu', 'Neu 2'],
      types: [{ type: 'mystery', count: 2 }],
      skips: [{ title: 'Teilweise', code: 'attachment', partial: true }],
      reduced: true,
    });
    await user.click(view().getByRole('button', { name: 'Datei auswählen …' }));
    await view().findByText('export.symbolon');
    await user.click(view().getByRole('button', { name: 'Vorschau' }));
    await user.type(await view().findByLabelText('Export-Code'), 'nein');
    await user.click(view().getByRole('button', { name: 'Öffnen' }));
    expect(await view().findByText('Der Export-Code öffnet diesen Export nicht.')).toBeTruthy();
    await user.clear(view().getByLabelText('Export-Code'));
    await user.type(view().getByLabelText('Export-Code'), 'code');
    await user.click(view().getByRole('button', { name: 'Öffnen' }));
    expect(await view().findByText(/argon2id mit 100 Durchläufen, 1024 MiB Speicher und 4 Spuren/)).toBeTruthy();
    await expectAccessible();
    await user.click(view().getByRole('button', { name: 'Fortfahren' }));
    expect(await view().findByText(/2 Einträge werden importiert/)).toBeTruthy();
    expect(view().getByText('mystery: 2')).toBeTruthy();
    expect(view().getByText('Teilweise – Anhang überschreitet die Grenzen (teilweise)')).toBeTruthy();
    expect(view().getByText('Bank')).toBeTruthy(); // a duplicate of the sample vault
    expect(view().getByText(/nur eingeschränkt abgeschottet/)).toBeTruthy();
    // another device writes one of them before the commit
    await importer.cancelImport();
    importer.next = { name: 'b.csv', format: 'csv', titles: ['Neu'] };
    await user.click(view().getByRole('button', { name: 'Abbrechen' }));
    await user.click(await view().findByRole('button', { name: 'Datei auswählen …' }));
    await user.click(await view().findByRole('button', { name: 'Vorschau' }));
    await view().findByText(/1 Eintrag wird importiert/);
    await user.click(view().getByRole('button', { name: 'Importieren' }));
    expect(await view().findByText('1 Eintrag importiert.')).toBeTruthy();
  });

  it('reports duplicates written meanwhile and a key derivation without a password', async () => {
    const { user, importer, backend } = await openView({
      name: 'k.ppk',
      format: 'ppk',
      kdf: { kind: 'argon2id', iterations: 100, memoryMiB: 1024, parallelism: 4 },
      titles: ['Eins', 'Zwei'],
    });
    await user.click(view().getByRole('button', { name: 'Datei auswählen …' }));
    await user.click(await view().findByRole('button', { name: 'Vorschau' }));
    await user.click(await view().findByRole('button', { name: 'Fortfahren' }));
    await view().findByText(/2 Einträge werden importiert/);
    const personal = (await backend.getOverview()).vaults[0]!.id;
    await backend.createItem(personal, { type: 'note', title: 'Zwei', urls: [], fields: [], notes: '', tags: [], signIn: [], totpSecret: undefined });
    await user.click(view().getByRole('button', { name: 'Importieren' }));
    expect(await view().findByText(/1 Eintrag kam inzwischen von einem anderen Gerät/)).toBeTruthy();
    expect(importer.next).not.toBeNull();
  });

  it('lets the user pick the format of an unknown file, the vault and duplicates', async () => {
    const { user } = await openView({ name: 'liste.txt', format: '', titles: ['Bank', 'Neu'] });
    await user.click(view().getByRole('button', { name: 'Datei auswählen …' }));
    await view().findByText('liste.txt');
    expect(view().getByRole('option', { name: 'Nicht erkannt – bitte wählen' })).toBeTruthy();
    expect(view().getByRole<HTMLButtonElement>('button', { name: 'Vorschau' }).disabled).toBe(true);
    await user.selectOptions(view().getByLabelText('Format'), 'csv');
    const vaultSelect = view().getByLabelText<HTMLSelectElement>('Ziel-Tresor');
    await user.selectOptions(vaultSelect, vaultSelect.options[1]!.value);
    await user.click(view().getByLabelText(/Auch Einträge importieren/));
    await user.click(view().getByRole('button', { name: 'Vorschau' }));
    expect(await view().findByText(/2 Einträge werden importiert/)).toBeTruthy();
  });

  it('shows why a file cannot be read and starts over', async () => {
    const { user } = await openView({ name: 'x.json', format: 'bitwarden', problem: 'restricted', titles: [] });
    await user.click(view().getByRole('button', { name: 'Datei auswählen …' }));
    await user.click(await view().findByRole('button', { name: 'Vorschau' }));
    expect(await view().findByText(/kontogebundener Bitwarden-Export/)).toBeTruthy();
    await user.click(view().getByRole('button', { name: 'Andere Datei' }));
    expect(await view().findByRole('button', { name: 'Datei auswählen …' })).toBeTruthy();
  });

  it('offers nothing to commit for an empty summary and cancels from every step', async () => {
    const { user, importer } = await openView({ name: 'a.csv', format: 'csv', titles: ['Bank'], password: 'p' });
    await user.click(view().getByRole('button', { name: 'Datei auswählen …' }));
    await user.click(await view().findByRole('button', { name: 'Abbrechen' }));
    await user.click(await view().findByRole('button', { name: 'Datei auswählen …' }));
    await user.click(await view().findByRole('button', { name: 'Vorschau' }));
    await user.type(await view().findByLabelText('Passwort der Datei'), 'p');
    await user.click(view().getByRole('button', { name: 'Abbrechen' }));
    importer.next = { name: 'k.ppk', format: 'ppk', kdf: { kind: 'aes-kdf', iterations: 1, memoryMiB: 0, parallelism: 0 }, titles: ['Bank'] };
    await user.click(await view().findByRole('button', { name: 'Datei auswählen …' }));
    await user.click(await view().findByRole('button', { name: 'Vorschau' }));
    await user.click(await view().findByRole('button', { name: 'Abbrechen' }));
    importer.next = { name: 'b.csv', format: 'csv', titles: ['Bank'] };
    await user.click(await view().findByRole('button', { name: 'Datei auswählen …' }));
    await user.click(await view().findByRole('button', { name: 'Vorschau' }));
    await view().findByText(/0 Einträge werden importiert/);
    expect(view().getByRole<HTMLButtonElement>('button', { name: 'Importieren' }).disabled).toBe(true);
    await user.click(view().getByRole('button', { name: 'Abbrechen' }));
    expect(await view().findByRole('button', { name: 'Datei auswählen …' })).toBeTruthy();
  });

  it('stays put when the dialog is cancelled and shows failures as toasts', async () => {
    const { user, importer } = await openView();
    importer.next = null;
    await user.click(view().getByRole('button', { name: 'Datei auswählen …' }));
    expect(view().getByRole('button', { name: 'Datei auswählen …' })).toBeTruthy();
    importer.next = { name: 'a.csv', format: 'csv', titles: ['Neu'] };
    importer.fail = 'invalid';
    await user.click(view().getByRole('button', { name: 'Datei auswählen …' }));
    expect(await screen.findByText('Die Eingaben sind unvollständig oder ungültig.')).toBeTruthy();
    await user.click(view().getByRole('button', { name: 'Datei auswählen …' }));
    importer.fail = 'unavailable';
    await user.click(await view().findByRole('button', { name: 'Vorschau' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    await user.click(view().getByRole('button', { name: 'Vorschau' }));
    await view().findByRole('heading', { name: 'Zusammenfassung' });
    importer.fail = 'not-found';
    await user.click(view().getByRole('button', { name: 'Importieren' }));
    await waitFor(() => {
      expect(screen.getByText('Nicht gefunden. Vielleicht wurde der Eintrag gelöscht.')).toBeTruthy();
    });
    importer.fail = 'locked';
    await user.click(view().getByRole('button', { name: 'Abbrechen' }));
    expect(await screen.findByText('Symbolon ist gesperrt.')).toBeTruthy();
  });

  it('says so when no vault is writable and is absent without the backend', async () => {
    const backend = new FakeBackend({ locked: false });
    renderWithBackend(<ImportSection vaults={[]} onChanged={() => undefined} />, backend);
    await (await import('@testing-library/user-event')).default.setup().click(screen.getByRole('button', { name: 'Datei auswählen …' }));
    expect(await screen.findByText('Kein Tresor, in den dieses Gerät schreiben darf.')).toBeTruthy();
    const without = new FakeBackend({ locked: false, importer: false });
    const { container } = renderWithBackend(<ImportSection vaults={[]} onChanged={() => undefined} />, without);
    expect(container.textContent).toBe('');
  });
});
