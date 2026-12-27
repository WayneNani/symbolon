import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { FAKE_KEY_PIN } from '../backend/fake-securitykey';
import { sampleData } from '../backend/sample';
import { expectAccessible, renderApp } from '../test/helpers';

async function openPlaces(...[options, prepare]: Parameters<typeof renderApp>) {
  const app = await renderApp({ securityKey: 'enrolled', ...options }, prepare);
  await app.user.click(screen.getByRole('button', { name: /^Sicherheit/ }));
  await screen.findByRole('heading', { name: 'Wo deine Anmeldewege liegen' });
  return app;
}

/** Reads the connected key under a name and returns the dialog with the result. */
async function readKey(name: string, ...args: Parameters<typeof renderApp>) {
  const app = await openPlaces(...args);
  await app.user.click(await screen.findByRole('button', { name: 'Security Key auslesen …' }));
  const ask = within(await screen.findByRole('dialog', { name: 'Security Key auslesen' }));
  const choice = ask.getByRole<HTMLSelectElement>('combobox', { name: 'Wie heißt der Schlüssel, der steckt?' });
  // Only names of keys are offered: a phone or a mailbox is none.
  expect(Array.from(choice.options).map((option) => option.text)).toEqual(['Bitte auswählen', 'YubiKey A', 'YubiKey B', 'Neuer Name …']);
  if (Array.from(choice.options).some((option) => option.value === name)) {
    await app.user.selectOptions(choice, name);
  } else {
    await app.user.selectOptions(choice, 'Neuer Name …');
    await app.user.keyboard(name);
  }
  await app.user.click(ask.getByRole('button', { name: 'Auslesen' }));
  await app.user.type(await ask.findByLabelText(/PIN/), FAKE_KEY_PIN);
  await app.user.click(ask.getByRole('button', { name: 'Auslesen' }));
  return { ...app, result: within(await screen.findByRole('dialog', { name: /auf „/ })) };
}

const place = (name: string) => {
  const details = screen.getByText(name, { selector: 'summary b' }).closest('details') as HTMLDetailsElement;
  return { details, ...within(details) };
};

describe('SignInPlaces', () => {
  it('lists the places with their logins and marks those that depend on one place', async () => {
    const { user } = await openPlaces();
    const key = place('YubiKey A');
    expect(key.getByText('3 Konten')).toBeTruthy();
    expect(key.getByText('bei 1 der einzige Weg')).toBeTruthy();
    expect(key.getAllByRole('listitem').map((row) => row.textContent)).toEqual([
      'BankPasskey, ohne PasswortÖffnen',
      'ForgejoSecurity Key, zweiter FaktorÖffnen',
      'MailPasskey, ohne Passworteinziger WegÖffnen',
    ]);
    expect(key.details.open).toBe(false);
    expect(place('YubiKey B').queryByText(/einzige/)).toBeNull();
    await expectAccessible();
    await user.click(place('Postfach').getByRole('button', { name: '„Shop-Konto“ öffnen' }));
    expect(await screen.findByRole('heading', { name: 'Shop-Konto' })).toBeTruthy();
  });

  it('says what to do without ways, and reads no key where the host has none', async () => {
    const data = sampleData(Date.now());
    data.items = data.items.map((item) => ({ ...item, detail: { ...item.detail, signIn: [] } }));
    const { user } = await renderApp({ data });
    await user.click(screen.getByRole('button', { name: /^Sicherheit/ }));
    expect(await screen.findByText(/^Noch keine\./)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Security Key auslesen …' })).toBeNull();
  });

  it('offers to try again when the places do not load', async () => {
    const { user, backend } = await openPlaces({}, (b) => {
      b.setFailure('getSignInPlaces', 'unavailable');
    });
    const retry = await screen.findByRole('button', { name: 'Erneut versuchen' });
    backend.setFailure('getSignInPlaces', null);
    await user.click(retry);
    expect(await screen.findByText('Postfach')).toBeTruthy();
  });

  it('reads a key and changes only what is ticked: a match, a choice, and nothing that is missing on the key', async () => {
    const { user, backend, result } = await readKey('YubiKey A');
    expect(screen.getByRole('dialog', { name: '3 Passkeys auf „YubiKey A“' })).toBeTruthy();
    await expectAccessible();
    // Mail names its passkey already; a login whose passkey was not found is never ticked by itself.
    expect(result.getByText('1 steht schon richtig in seinem Eintrag.')).toBeTruthy();
    expect(result.getByRole('checkbox', { name: 'git.example.org · alex → Forgejo' })).toHaveProperty('checked', true);
    expect(result.getByRole('checkbox', { name: 'Weg aus „Bank“ entfernen' })).toHaveProperty('checked', false);
    expect(result.getByText('Privat')).toBeTruthy();
    const choice = result.getByRole('combobox', { name: 'Eintrag für login.microsoft.com · alex@example.org' });
    expect(choice).toHaveProperty('value', '');
    // What the user may only read is not offered.
    const offered = within(choice).getAllByRole('option').map((option) => (option as HTMLOptionElement).value);
    const { vaults } = await backend.getOverview();
    const logins = await backend.listItems({ scope: { kind: 'all' }, text: '', filter: 'login' });
    const fixed = logins.filter((login) => vaults.some((vault) => vault.id === login.vaultId && !vault.writable));
    expect(fixed.length).toBeGreaterThan(0);
    expect(offered.filter((id) => fixed.some((login) => login.id === id))).toEqual([]);
    await user.selectOptions(choice, 'shop');
    await user.click(result.getByRole('button', { name: '2 Einträge ändern' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(screen.getAllByRole('status').at(-1)?.textContent).toBe('2 Einträge geändert');
    const ways = async (id: string) => (await backend.getItem(id)).signIn;
    expect(await ways('forgejo')).toContainEqual({ kind: 'passkey', where: 'YubiKey A' });
    expect(await ways('shop')).toEqual([{ kind: 'email', where: 'Postfach' }, { kind: 'passkey', where: 'YubiKey A' }]);
    expect(await ways('bank')).toContainEqual({ kind: 'passkey', where: 'YubiKey A' });
    await waitFor(() => {
      expect(place('YubiKey A').getByText('4 Konten')).toBeTruthy();
    });
  });

  it('removes a way only when the user ticks it', async () => {
    const { user, backend, result } = await readKey('YubiKey A');
    await user.click(result.getByRole('checkbox', { name: 'git.example.org · alex → Forgejo' }));
    expect(result.getByRole('button', { name: '0 Einträge ändern' })).toHaveProperty('disabled', true);
    const forgejo = result.getByRole('checkbox', { name: 'git.example.org · alex → Forgejo' });
    await user.click(forgejo);
    await user.click(forgejo);
    const bank = result.getByRole('checkbox', { name: 'Weg aus „Bank“ entfernen' });
    await user.click(bank);
    await user.click(bank);
    await user.click(bank);
    await user.click(result.getByRole('button', { name: '1 Eintrag ändern' }));
    await waitFor(async () => {
      expect((await backend.getItem('bank')).signIn).toEqual([{ kind: 'phone', where: 'Handy' }]);
    });
    expect((await backend.getItem('forgejo')).signIn).toHaveLength(2);
  });

  it('puts the logins of the website first and keeps what was saved when a later item fails', async () => {
    const { user, backend, result } = await readKey('Neuer Schlüssel', {}, (b) => {
      b.securityKey!.residents = [{ rpId: 'git.example.org', user: 'jemand' }, { rpId: 'mail.example.org', user: 'alex' }];
    });
    const choice = result.getByRole('combobox', { name: 'Eintrag für git.example.org · jemand' });
    expect(within(within(choice).getByRole('group', { name: 'Passt zur Webseite' })).getAllByRole('option').map((o) => o.textContent)).toEqual([
      'Forgejo · git.example.org · alex',
    ]);
    expect(within(within(choice).getByRole('group', { name: 'Andere Logins' })).queryByText(/Forgejo/)).toBeNull();
    await user.selectOptions(choice, 'forgejo');
    const set = backend.securityKey!.setKeyPasskey.bind(backend.securityKey);
    backend.securityKey!.setKeyPasskey = (itemId, ...rest) => (itemId === 'mail' ? Promise.reject(new Error('x')) : set(itemId, ...rest));
    await user.click(result.getByRole('button', { name: '2 Einträge ändern' }));
    await waitFor(async () => {
      expect((await backend.getItem('forgejo')).signIn).toHaveLength(3);
    });
    await user.click(result.getByRole('button', { name: 'Schließen' }));
    expect(await screen.findByText('Neuer Schlüssel')).toBeTruthy();
  });

  it('says when the key is empty', async () => {
    const { result } = await readKey('YubiKey C', {}, (b) => {
      b.securityKey!.residents = [];
    });
    expect(result.getByText('Auf dem Schlüssel liegt kein Passkey.')).toBeTruthy();
  });

  it('explains a key that cannot list its passkeys, and takes the name of a known place', async () => {
    const { user } = await openPlaces({}, (b) => {
      b.securityKey!.fail = 'security-key-unsuitable';
    });
    await user.click(await screen.findByRole('button', { name: 'Security Key auslesen …' }));
    const dialog = within(await screen.findByRole('dialog'));
    expect(dialog.getByRole('button', { name: 'Auslesen' })).toHaveProperty('disabled', true);
    await user.selectOptions(dialog.getByRole('combobox'), 'YubiKey B');
    await user.click(dialog.getByRole('button', { name: 'Auslesen' }));
    expect((await dialog.findByRole('alert')).textContent).toBe('Dieser Schlüssel kann seine Passkeys nicht auflisten.');
    await user.click(dialog.getByRole('button', { name: 'Abbrechen' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});
