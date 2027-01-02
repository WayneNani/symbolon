import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { FakeBackend } from '../backend/fake';
import type { FakeLinks } from '../backend/fake-links';
import type { ShareLinkDraft } from '../backend/links-types';
import type { VaultSummary } from '../backend/types';
import { expectAccessible, findInDom, renderWithBackend } from '../test/helpers';
import { ItemDetailView } from './ItemDetail';

async function renderDetail(itemId: string, options: { links?: boolean } = {}) {
  const backend = new FakeBackend({ locked: false, ...options });
  const vaults: VaultSummary[] = (await backend.getOverview()).vaults;
  const drafts: ShareLinkDraft[] = [];
  const links = backend.links;
  if (links !== undefined) {
    const create = links.createShareLink.bind(links);
    links.createShareLink = (id, draft) => {
      drafts.push(draft);
      return create(id, draft);
    };
  }
  renderWithBackend(
    <main>
      <ItemDetailView itemId={itemId} vaults={vaults} onEdit={() => undefined} onChanged={() => undefined} onTrashed={() => undefined} onTag={() => undefined} onPlace={() => undefined} onTransfer={() => undefined} />
    </main>,
    backend,
  );
  await screen.findByRole('heading', { level: 2 });
  return { user: userEvent.setup(), links: links as FakeLinks, drafts };
}

describe('ShareLinkDialog', () => {
  it('shares chosen parts of an item; the link goes to the clipboard, not into the page', async () => {
    const { user, links, drafts } = await renderDetail('mail');
    await user.click(screen.getByRole('button', { name: 'Per Link teilen' }));
    const dialog = await screen.findByRole('dialog', { name: 'Per Link teilen' });
    await expectAccessible();
    expect(within(dialog).queryByRole('checkbox', { name: 'Notizen' })).toBeNull();
    await user.click(within(dialog).getByRole('checkbox', { name: 'Benutzername' }));
    await user.click(within(dialog).getByRole('checkbox', { name: 'Adressen' }));
    await user.selectOptions(within(dialog).getByRole('combobox', { name: 'Gültig für' }), '1');
    await user.clear(within(dialog).getByRole('spinbutton'));
    await user.type(within(dialog).getByRole('spinbutton'), '3');
    await user.type(within(dialog).getByLabelText(/Passwort \(auf anderem Weg/), 'lang genug');
    await user.click(within(dialog).getByRole('button', { name: 'Erstellen und kopieren' }));
    expect(await screen.findByText(/Link kopiert/)).toBeTruthy();
    expect(drafts).toHaveLength(1);
    expect(drafts[0]).toMatchObject({ urls: false, notes: false, expiresHours: 1, maxViews: 3, password: 'lang genug', email: null });
    expect(drafts[0]?.fieldIds).toHaveLength(1);
    expect(findInDom(links.copied[0] as string).text).toBe(false);
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('asks before sharing a private SSH key and needs something to share', async () => {
    const { user, links, drafts } = await renderDetail('deploy-key');
    await user.click(screen.getByRole('button', { name: 'Per Link teilen' }));
    const dialog = await screen.findByRole('dialog');
    const create = within(dialog).getByRole('button', { name: 'Erstellen und kopieren' });
    expect((create as HTMLButtonElement).disabled).toBe(true);
    await user.click(within(dialog).getByRole('checkbox', { name: /privater SSH-Schlüssel/ }));
    expect((create as HTMLButtonElement).disabled).toBe(false);
    for (const box of within(dialog).getAllByRole('checkbox')) {
      if ((box as HTMLInputElement).checked) {
        await user.click(box);
      }
    }
    expect((create as HTMLButtonElement).disabled).toBe(true);
    await user.click(within(dialog).getAllByRole('checkbox')[0]!);
    links.failNext('createShareLink', 'invalid');
    await user.click(create);
    expect(await screen.findByText('Die Eingaben sind unvollständig oder ungültig.')).toBeTruthy();
    expect(drafts[0]?.allowPrivateKey).toBe(false);
    const confirm = () => screen.getByRole<HTMLInputElement>('checkbox', { name: /privater SSH-Schlüssel/ });
    for (const box of within(dialog).getAllByRole<HTMLInputElement>('checkbox')) {
      if (!box.checked) {
        await user.click(box);
      }
    }
    expect(confirm().checked).toBe(true);
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    // The confirmation counts for one dialog: the next one asks again.
    await user.click(screen.getByRole('button', { name: 'Per Link teilen' }));
    await screen.findByRole('dialog');
    expect(confirm().checked).toBe(false);
  });

  it('asks for a code by mail: says where not to send the link, before and after', async () => {
    const { user, links, drafts } = await renderDetail('mail');
    await user.click(screen.getByRole('button', { name: 'Per Link teilen' }));
    const dialog = await screen.findByRole('dialog', { name: 'Per Link teilen' });
    const address = within(dialog).getByRole('textbox', { name: 'E-Mail-Adresse des Empfängers' });
    expect(within(dialog).queryByText(/nicht an dieselbe Adresse/)).toBeNull();
    await user.type(address, '  ');
    expect(within(dialog).queryByText(/nicht an dieselbe Adresse/)).toBeNull();
    await user.type(address, 'jo@example.net ');
    expect(within(dialog).getByText(/nicht an dieselbe Adresse/)).toBeTruthy();
    expect(address.getAttribute('aria-invalid')).toBe('false');
    await expectAccessible();
    await user.click(within(dialog).getByRole('button', { name: 'Erstellen und kopieren' }));
    const done = await screen.findByRole('dialog', { name: 'Link kopiert' });
    expect(drafts[0]?.email).toBe('jo@example.net');
    expect(within(done).getByText('Schick den Link nicht an jo@example.net, sondern zum Beispiel per Messenger.')).toBeTruthy();
    expect(within(done).getByText(/Er kommt an jo@example.net und gilt 10 Minuten/)).toBeTruthy();
    expect(within(done).getByText(/Die Zwischenablage wird nach 30 s geleert/)).toBeTruthy();
    expect(findInDom(links.copied[0] as string).text).toBe(false);
    await expectAccessible();
    expect(document.activeElement).toBe(within(done).getByRole('button', { name: 'Fertig' }));
    await user.click(within(done).getByRole('button', { name: 'Fertig' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('stays open while the link is created', async () => {
    const { user, links } = await renderDetail('mail');
    await user.click(screen.getByRole('button', { name: 'Per Link teilen' }));
    const dialog = await screen.findByRole('dialog');
    const create = links.createShareLink.bind(links);
    let answer: () => void = () => undefined;
    links.createShareLink = async (id, draft) => {
      await new Promise<void>((resolve) => {
        answer = resolve;
      });
      return create(id, draft);
    };
    await user.type(within(dialog).getByRole('textbox', { name: 'E-Mail-Adresse des Empfängers' }), 'jo@example.net');
    await user.click(within(dialog).getByRole('button', { name: 'Erstellen und kopieren' }));
    await user.keyboard('{Escape}');
    expect(within(dialog).getByRole<HTMLButtonElement>('button', { name: 'Abbrechen' }).disabled).toBe(true);
    answer();
    expect(await screen.findByRole('dialog', { name: 'Link kopiert' })).toBeTruthy();
  });

  it.each([
    ['mail-address', /Diese E-Mail-Adresse geht nicht/],
    ['no-mail', /Dein Server verschickt keine Bestätigungs-Mails/],
  ] as const)('keeps the input when the address is refused (%s)', async (code, text) => {
    const { user, links } = await renderDetail('mail');
    await user.click(screen.getByRole('button', { name: 'Per Link teilen' }));
    const dialog = await screen.findByRole('dialog');
    const address = within(dialog).getByRole<HTMLInputElement>('textbox', { name: 'E-Mail-Adresse des Empfängers' });
    await user.type(address, 'jo@example.net');
    links.failNext('createShareLink', code);
    await user.click(within(dialog).getByRole('button', { name: 'Erstellen und kopieren' }));
    expect((await within(dialog).findByRole('alert')).textContent).toMatch(text);
    expect(address.value).toBe('jo@example.net');
    expect(address.getAttribute('aria-invalid')).toBe('true');
    expect(within(dialog).queryByText(/nicht an dieselbe Adresse/)).toBeNull();
    await expectAccessible();
    await user.clear(address);
    expect(within(dialog).queryByRole('alert')).toBeNull();
    await user.click(within(dialog).getByRole('button', { name: 'Erstellen und kopieren' }));
    expect(await screen.findByText(/Link kopiert, gültig/)).toBeTruthy();
  });

  it('offers notes when the item has some, and nothing without links', async () => {
    const { user } = await renderDetail('insurance');
    await user.click(screen.getByRole('button', { name: 'Per Link teilen' }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('checkbox', { name: 'Notizen' }));
    await user.click(within(dialog).getByRole('button', { name: 'Erstellen und kopieren' }));
    expect(await screen.findByText(/Link kopiert/)).toBeTruthy();
  });

  it('is absent without links', async () => {
    await renderDetail('mail', { links: false });
    expect(screen.queryByRole('button', { name: 'Per Link teilen' })).toBeNull();
  });
});
