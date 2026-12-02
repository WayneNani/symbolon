import type { ImportBackend, ImportFile, ImportPreview, ImportRequest, ImportResult } from './import-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** ImportBackend over the Wails bindings (OI-103). */
export class WailsImport implements ImportBackend {
  constructor(private readonly call: Call) {}

  chooseImportFile(): Promise<ImportFile | null> {
    return this.call('ChooseImportFile');
  }
  importPreview(request: ImportRequest): Promise<ImportPreview> {
    return this.call('ImportPreview', request);
  }
  importCommit(): Promise<ImportResult> {
    return this.call('ImportCommit');
  }
  cancelImport(): Promise<void> {
    return this.call('CancelImport');
  }
}
