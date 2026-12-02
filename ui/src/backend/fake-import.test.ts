import { describe, expect, it } from 'vitest';
import { FakeBackend } from './fake';
import type { FakeImport } from './fake-import';
import type { ImportRequest } from './import-types';

const request = (r: Partial<ImportRequest> = {}): ImportRequest => ({
  format: 'auto',
  vaultId: 'private',
  password: null,
  allowDuplicates: false,
  confirmKdf: false,
  ...r,
});

describe('FakeImport', () => {
  it('refuses what the Go side refuses', async () => {
    const backend = new FakeBackend({ locked: false });
    const importer = backend.importer as FakeImport;
    await expect(importer.importPreview(request())).rejects.toMatchObject({ code: 'not-found' });
    await expect(importer.importCommit()).rejects.toMatchObject({ code: 'not-found' });
    await importer.chooseImportFile();
    await expect(importer.importPreview(request({ vaultId: 'nope' }))).rejects.toMatchObject({ code: 'not-found' });
    await expect(importer.importPreview(request({ vaultId: 'streaming' }))).rejects.toMatchObject({ code: 'invalid' });
    await expect(importer.importPreview(request({ confirmKdf: true }))).rejects.toMatchObject({ code: 'invalid' });
    importer.next = { name: 'x', format: '', titles: [] };
    await importer.chooseImportFile();
    await expect(importer.importPreview(request())).rejects.toMatchObject({ code: 'invalid' });
    await backend.lock();
    await expect(importer.chooseImportFile()).rejects.toMatchObject({ code: 'locked' });
  });
});
