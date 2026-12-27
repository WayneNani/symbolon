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
      <ItemDetailView itemId={itemId} vaults={vaults} onEdit={() => undefined} onChanged={() => undefined} onTrashed={() => undefined} onTag={() => undefined} onPlace={() => undefined} />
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
    await user.type(within(dialog).getByLabelText(/Passwort \(optional/), 'lang genug');
    await user.click(within(dialog).getByRole('button', { name: 'Erstellen und kopieren' }));
    expect(await screen.findByText(/Link kopiert/)).toBeTruthy();
    expect(drafts).toHaveLength(1);
    expect(drafts[0]).toMatchObject({ urls: false, notes: false, expiresHours: 1, maxViews: 3, password: 'lang genug' });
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
