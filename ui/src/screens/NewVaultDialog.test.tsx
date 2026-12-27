import { screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { FakeSharing } from '../backend/fake-sharing';
import { expectAccessible, renderApp } from '../test/helpers';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));

async function openDialog(options: Parameters<typeof renderApp>[0] = {}) {
  const app = await renderApp(options);
  await app.user.click(nav().getByRole('button', { name: 'Neuer Tresor' }));
  const form = within(await screen.findByRole('dialog', { name: 'Neuer Tresor' }));
  const sharing = app.backend.sharing as FakeSharing;
  return { ...app, form, sharing, create: vi.spyOn(sharing, 'createVault') };
}

describe('NewVaultDialog (spec/05 VL-1)', () => {
  it('creates a vault for items and opens it', async () => {
    const { user, form, create } = await openDialog();
    const submit = form.getByRole<HTMLButtonElement>('button', { name: 'Anlegen' });
    expect(submit.disabled).toBe(true);
    await expectAccessible();
    await user.type(form.getByLabelText('Name'), ' Unser Haus ');
    await user.click(submit);
    expect(await screen.findByText('Tresor „Unser Haus“ ist angelegt.')).toBeTruthy();
    expect(create).toHaveBeenCalledWith('Unser Haus', 'shared', '');
    expect(await screen.findByRole('heading', { name: 'Unser Haus' })).toBeTruthy();
    expect(within(nav().getByRole('list', { name: 'Tresore' })).getByText('Unser Haus')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Zugriff auf „Unser Haus“' }));
    expect(await screen.findByText(/Außer dir hat niemand Zugriff/)).toBeTruthy();
  });

  it('gives a vault to an org, but never one for programs', async () => {
    const { user, form, create } = await openDialog();
    await user.type(form.getByLabelText('Name'), 'deploy');
    await user.selectOptions(await form.findByLabelText('Gehört'), 'Team Infrastruktur');
    expect(form.getByText(/entscheidet mit, wer Zugriff hat/)).toBeTruthy();
    await user.click(form.getByRole('radio', { name: /Für Programme/ }));
    expect(form.queryByLabelText('Gehört')).toBeNull();
    await user.click(form.getByRole('button', { name: 'Anlegen' }));
    expect(create).toHaveBeenLastCalledWith('deploy', 'secrets', '');
    await user.click(nav().getByRole('button', { name: 'Neuer Tresor' }));
    const again = within(await screen.findByRole('dialog', { name: 'Neuer Tresor' }));
    await user.type(again.getByLabelText('Name'), 'Technik');
    await user.selectOptions(await again.findByLabelText('Gehört'), 'Team Infrastruktur');
    await user.click(again.getByRole('button', { name: 'Anlegen' }));
    expect(create).toHaveBeenLastCalledWith('Technik', 'shared', 'team');
  });

  it('explains a name that does not work and other failures', async () => {
    const { user, form, sharing } = await openDialog({ admin: false });
    expect(form.queryByLabelText('Gehört')).toBeNull();
    await user.type(form.getByLabelText('Name'), 'Haushalt');
    await user.click(form.getByRole('button', { name: 'Anlegen' }));
    expect((await form.findByRole('alert')).textContent).toMatch(/^Diesen Namen gibt es schon/);
    await user.type(form.getByLabelText('Name'), ' 2');
    expect(form.queryByRole('alert')).toBeNull();
    sharing.fail = 'unavailable';
    await user.click(form.getByRole('button', { name: 'Anlegen' }));
    expect(await screen.findByText('Der Dienst ist gerade nicht erreichbar.')).toBeTruthy();
    await user.click(form.getByRole('button', { name: 'Abbrechen' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('says that the org does not allow it yet, not that the name is wrong', async () => {
    const { user, form, sharing } = await openDialog();
    await user.type(form.getByLabelText('Name'), 'Technik');
    sharing.fail = 'invalid';
    await user.click(form.getByRole('button', { name: 'Anlegen' }));
    expect(await screen.findByText('Die Eingaben sind unvollständig oder ungültig.')).toBeTruthy();
    await user.selectOptions(await form.findByLabelText('Gehört'), 'Team Infrastruktur');
    sharing.fail = 'invalid';
    await user.click(form.getByRole('button', { name: 'Anlegen' }));
    expect((await form.findByRole('alert')).textContent).toMatch(/^Die Organisation lässt das noch nicht zu/);
    await user.selectOptions(form.getByLabelText('Gehört'), 'mir');
    expect(form.queryByRole('alert')).toBeNull();
  });

  it('is left out where the host cannot create or share vaults', async () => {
    const { user } = await renderApp({ sharing: false });
    expect(nav().queryByRole('button', { name: 'Neuer Tresor' })).toBeNull();
    await user.click(await nav().findByRole('button', { name: /^Haushalt/ }));
    expect(await screen.findByRole('heading', { name: 'Haushalt' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^Zugriff/ })).toBeNull();
  });
});
