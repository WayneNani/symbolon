import type { ExportBackend, ExportFormat, ExportResult } from './export-types';
import { BackendError, type BackendErrorCode } from './types';

/** In-memory ExportBackend for tests and the preview: records the calls, writes nothing. */
export class FakeExport implements ExportBackend {
  readonly calls: { format: ExportFormat; vaultIds: string[] }[] = [];
  /** Test hook: the PIN that the device needs, of its security key or its TPM. */
  pin = '';
  tpm = false;
  /** Test hook: the next calls reject with this code. */
  failure: BackendErrorCode | null = null;
  /** Test hook: fields of the result. */
  result: Partial<ExportResult> = {};

  exportData(format: ExportFormat, vaultIds: string[], pin: string): Promise<ExportResult> {
    if (this.failure !== null) {
      return Promise.reject(new BackendError(this.failure));
    }
    if (pin !== this.pin) {
      return Promise.reject(new BackendError(pin === '' ? (this.tpm ? 'tpm-pin-required' : 'pin-required') : this.tpm ? 'tpm-pin' : 'pin-invalid'));
    }
    this.calls.push({ format, vaultIds });
    const code = format === 'backup' ? '7KQF-29XM-W3PD-8HTR-5NVC-Q2JB-P4TD' : '';
    return Promise.resolve({ saved: true, code, items: format === 'backup' ? 0 : 12, left: [], notes: [], ...this.result });
  }
}
