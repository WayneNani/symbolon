import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { FakeBackend } from '../backend/fake';
import { expectAccessible, renderWithBackend } from '../test/helpers';
import { ItemDetailView } from './ItemDetail';

/** forgejo gets an attachment (version 5) that version 6 removes again. */
async function openVersion(rev: number, prepare: (backend: FakeBackend) => void = () => undefined) {
  const backend = new FakeBackend({ locked: false });
  const att = await backend.addAttachment('forgejo');
  await backend.removeAttachment('forgejo', att?.id as string);
  prepare(backend);
  const vaults = (await new FakeBackend({ locked: false }).getOverview()).vaults;
  const onChanged = vi.fn();
  const user = userEvent.setup();
  renderWithBackend(
    <main>
      <ItemDetailView itemId="forgejo" vaults={vaults} onEdit={vi.fn()} onChanged={onChanged} onTrashed={vi.fn()} onTag={vi.fn()} onPlace={vi.fn()} onTransfer={vi.fn()} />
    </main>,
    backend,
  );
  await user.click(await screen.findByRole('button', { name: /^Verlauf · / }));
  const dialog = within(await screen.findByRole('dialog', { name: /^Verlauf von / }));
  await user.click(await dialog.findByRole('button', { name: `Version ${String(rev)} mit der aktuellen Version vergleichen` }));
  return { backend, user, dialog, onChanged, name: att?.name as string };
}

const toast = () => screen.getAllByRole('status').at(-1)?.textContent;

describe('VersionActions', () => {
  it('saves an attachment of an older version', async () => {
    const { backend, user, dialog, name } = await openVersion(5);
    const files = within(await dialog.findByRole('region', { name: 'Anhänge von Version 5' }));
    await user.click(await files.findByRole('button', { name: `${name} aus dieser Version speichern` }));
    await waitFor(() => {
      expect(toast()).toBe(`${name} gespeichert`);
    });
    expect(backend.saved).toHaveLength(1);
    backend.cancelDialogs = true;
    await user.click(files.getByRole('button', { name: `${name} aus dieser Version speichern` }));
    backend.cancelDialogs = false;
    backend.setFailure('saveVersionAttachment', 'withheld');
    await user.click(files.getByRole('button', { name: `${name} aus dieser Version speichern` }));
    await waitFor(() => {
      expect(toast()).toMatch(/Server/);
    });
    backend.setFailure('saveVersionAttachment', null);
    expect(backend.saved).toHaveLength(1);
    await expectAccessible();
  });

  it('restores an older version after a confirmation', async () => {
    const { backend, user, dialog, onChanged } = await openVersion(5);
    await user.click(await dialog.findByRole('button', { name: 'Diese Version wiederherstellen' }));
    const confirm = await screen.findByRole('dialog', { name: 'Version 5 wiederherstellen?' });
    await user.click(within(confirm).getByRole('button', { name: 'Abbrechen' }));
    expect((await backend.getHistory('forgejo')).versions).toHaveLength(6);
    await user.click(dialog.getByRole('button', { name: 'Diese Version wiederherstellen' }));
    await user.click(within(await screen.findByRole('dialog', { name: 'Version 5 wiederherstellen?' })).getByRole('button', { name: 'Diese Version wiederherstellen' }));
    await waitFor(() => {
      expect(onChanged).toHaveBeenCalled();
    });
    expect((await backend.getItem('forgejo')).attachments).toHaveLength(1);
    expect((await backend.getHistory('forgejo')).versions).toHaveLength(7);
  });

  it('reports a failed restore and versions without attachments', async () => {
    const { backend, user, dialog } = await openVersion(1, (b) => {
      b.setFailure('restoreVersion', 'withheld');
    });
    expect(await dialog.findByText('Diese Version hat keine Anhänge.')).toBeTruthy();
    await user.click(dialog.getByRole('button', { name: 'Diese Version wiederherstellen' }));
    await user.click(within(await screen.findByRole('dialog', { name: 'Version 1 wiederherstellen?' })).getByRole('button', { name: 'Diese Version wiederherstellen' }));
    await waitFor(() => {
      expect(toast()).toMatch(/Server/);
    });
    expect((await backend.getHistory('forgejo')).versions).toHaveLength(6);
  });

  it('shows a failed list with a retry', async () => {
    const { backend, dialog, user } = await openVersion(5, (b) => {
      b.setFailure('getVersionAttachments', 'unavailable');
    });
    await dialog.findByRole('button', { name: /erneut/i });
    backend.setFailure('getVersionAttachments', null);
    await user.click(await dialog.findByRole('button', { name: /erneut/i }));
    expect(await dialog.findByRole('button', { name: /aus dieser Version speichern/ })).toBeTruthy();
  });

  it('refuses the current version and unknown attachments in the fake', async () => {
    const backend = new FakeBackend({ locked: false });
    const versions = (await backend.getHistory('forgejo')).versions;
    await expect(backend.restoreVersion('forgejo', versions[0]?.rev as number)).rejects.toThrow();
    await expect(backend.saveVersionAttachment('forgejo', 1, 'nope')).rejects.toThrow();
  });

  it('offers no restore in a read-only vault', async () => {
    const backend = new FakeBackend({ locked: false });
    const vaults = (await backend.getOverview()).vaults;
    const user = userEvent.setup();
    renderWithBackend(
      <main>
        <ItemDetailView itemId="netflix" vaults={vaults} onEdit={vi.fn()} onChanged={vi.fn()} onTrashed={vi.fn()} onTag={vi.fn()} onPlace={vi.fn()} onTransfer={vi.fn()} />
      </main>,
      backend,
    );
    await user.click(await screen.findByRole('button', { name: /^Verlauf · / }));
    const dialog = within(await screen.findByRole('dialog', { name: /^Verlauf von / }));
    const compare = dialog.queryAllByRole('button', { name: /mit der aktuellen Version vergleichen/ });
    if (compare.length > 0) {
      await user.click(compare[0]!);
      expect(await dialog.findByRole('region', { name: /^Anhänge von Version/ })).toBeTruthy();
    }
    expect(dialog.queryByRole('button', { name: 'Diese Version wiederherstellen' })).toBeNull();
  });
});
