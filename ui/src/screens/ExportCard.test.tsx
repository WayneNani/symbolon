import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { FakeExport } from '../backend/fake-export';
import { BackendError } from '../backend/types';
import { expectAccessible, renderApp } from '../test/helpers';

const dialog = async (name: string) => within(await screen.findByRole('dialog', { name }));
const PLAIN = /^Für einen anderen Passwortmanager/;

async function open(prepare: (exporter: FakeExport) => void = () => undefined) {
  const app = await renderApp({}, (backend) => {
    prepare(backend.exporter as FakeExport);
  });
  await app.user.click(screen.getByRole('button', { name: 'Einstellungen' }));
  await app.user.click(await screen.findByRole('button', { name: 'Exportieren …' }));
  return { ...app, exporter: app.backend.exporter as FakeExport, form: await dialog('Daten exportieren') };
}

describe('ExportCard (spec/05 §15.2)', () => {
  it('writes the encrypted backup and shows its code until the user wrote it down', async () => {
    const { user, exporter, form } = await open();
    await expectAccessible();
    await user.click(form.getByRole('button', { name: 'Speichern unter …' }));
    const done = await dialog('Sicherung gespeichert');
    expect(exporter.calls).toEqual([{ format: 'backup', vaultIds: [] }]);
    expect(done.getByText(/^7KQF-/)).toBeTruthy();
    expect(done.queryByRole('button', { name: 'Abbrechen' })).toBeNull();
    await expectAccessible();
    await user.keyboard('{Escape}');
    expect(screen.getByRole('dialog', { name: 'Sicherung gespeichert' })).toBeTruthy();
    const close = done.getByRole<HTMLButtonElement>('button', { name: 'Fertig' });
    expect(close.disabled).toBe(true);
    await user.click(done.getByRole('checkbox', { name: 'Ich habe den Code aufgeschrieben' }));
    await user.click(close);
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.body.textContent).not.toContain('7KQF-');
  });

  it('writes one vault for another password manager', async () => {
    const { user, exporter, form } = await open();
    await user.click(form.getByRole('radio', { name: PLAIN }));
    await form.findByRole('option', { name: 'Haushalt' });
    await user.selectOptions(form.getByRole('combobox', { name: 'Tresore' }), 'Haushalt');
    await user.selectOptions(form.getByRole('combobox', { name: 'Format' }), 'CSV');
    await expectAccessible();
    await user.click(form.getByRole('button', { name: 'Speichern unter …' }));
    expect(await screen.findByText('Einträge exportiert: 12. Lösche die Datei nach dem Import.')).toBeTruthy();
    expect(exporter.calls).toEqual([{ format: 'csv', vaultIds: ['household'] }]);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('asks for the PIN of the security key on a device without a key store', async () => {
    const { user, exporter, form } = await open((e) => {
      e.pin = '1234';
    });
    await user.click(form.getByRole('button', { name: 'Speichern unter …' }));
    const pin = await form.findByLabelText<HTMLInputElement>('PIN deines Sicherheitsschlüssels');
    expect(form.queryByRole('alert')).toBeNull();
    expect(form.getByRole<HTMLButtonElement>('button', { name: 'Speichern unter …' }).disabled).toBe(true);
    await user.type(pin, '99{Enter}');
    expect(await form.findByRole('alert')).toBeTruthy();
    expect(pin.value).toBe('');
    await expectAccessible();
    exporter.failure = 'security-key';
    await user.type(pin, '1234{Enter}');
    await waitFor(() => {
      expect(pin.value).toBe('');
    });
    exporter.failure = null;
    await user.type(pin, '1234{Enter}');
    await dialog('Sicherung gespeichert');
    expect(exporter.calls).toHaveLength(1);
  });

  it('asks for the PIN of the TPM', async () => {
    const { user, exporter, form } = await open((e) => {
      e.pin = 'rotes-fahrrad';
      e.tpm = true;
    });
    await user.click(form.getByRole('button', { name: 'Speichern unter …' }));
    const pin = await form.findByLabelText('PIN für den TPM-Chip');
    expect(form.queryByRole('alert')).toBeNull();
    await user.type(pin, 'falsch{Enter}');
    expect((await form.findByRole('alert')).textContent).toBe('Die PIN stimmt nicht. Bitte erneut eingeben.');
    await user.type(pin, 'rotes-fahrrad{Enter}');
    await dialog('Sicherung gespeichert');
    expect(exporter.calls).toHaveLength(1);
  });

  it('names what the file does not have', async () => {
    const { user, exporter, form } = await open((e) => {
      e.result = {
        left: ['Team'],
        notes: [
          { title: 'Bank', code: 'attachment' },
          { title: 'Mail', code: 'passkey' },
        ],
      };
    });
    await user.click(form.getByRole('radio', { name: PLAIN }));
    await user.click(form.getByRole('button', { name: 'Speichern unter …' }));
    const done = await dialog('Export gespeichert');
    expect(exporter.calls).toEqual([{ format: 'cxf', vaultIds: [] }]);
    expect(done.getByText(/^Nicht in der Datei: Team\./)).toBeTruthy();
    expect(done.getAllByRole('listitem').map((li) => li.textContent)).toEqual(['Anhänge von „Bank“', 'Passkey von „Mail“']);
    expect(done.queryByRole('checkbox')).toBeNull();
    await expectAccessible();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('stays open when the user cancels the file dialog or it fails, and offers all vaults without a list of them', async () => {
    const { user, backend, exporter, form } = await open((e) => {
      e.result = { saved: false };
    });
    vi.spyOn(backend, 'getOverview').mockRejectedValue(new BackendError('unavailable'));
    await user.click(form.getByRole('radio', { name: PLAIN }));
    const vaults = form.getByRole('combobox', { name: 'Tresore' });
    expect(within(vaults).getAllByRole('option')).toHaveLength(1);
    await user.click(form.getByRole('radio', { name: /^Verschlüsselte Sicherung/ }));
    const save = form.getByRole<HTMLButtonElement>('button', { name: 'Speichern unter …' });
    await user.click(save);
    await waitFor(() => {
      expect(save.disabled).toBe(false);
    });
    exporter.failure = 'cancelled';
    await user.click(save);
    await waitFor(() => {
      expect(save.disabled).toBe(false);
    });
    await user.click(form.getByRole('button', { name: 'Abbrechen' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('is absent where the host has no exports', async () => {
    const { user } = await renderApp({ exporter: false });
    await user.click(screen.getByRole('button', { name: 'Einstellungen' }));
    await screen.findByRole('heading', { name: 'Einstellungen' });
    expect(screen.queryByText('Daten exportieren')).toBeNull();
  });
});
