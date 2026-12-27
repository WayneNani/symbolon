/**
 * Exports (spec/05 §15.2, spec/11 IE-20): part of the VaultBackend contract as `VaultBackend.exporter`. The app asks for the
 * user again, then for a file; no value reaches the UI except the code that opens the encrypted backup.
 */

/** The encrypted backup of everything, or a file in clear for another password manager. */
export type ExportFormat = 'backup' | 'cxf' | 'csv';

export interface ExportResult {
  /** False when the user cancelled. */
  saved: boolean;
  /** Opens the backup; shown this once, stored nowhere. */
  code: string;
  /** How many items a file in clear has. */
  items: number;
  /** Vaults that are not in the file. */
  left: string[];
  /** What the format cannot hold. */
  notes: ExportNote[];
}

export interface ExportNote {
  title: string;
  code: 'attachment' | 'passkey' | 'ssh-key';
}

export interface ExportBackend {
  /** Writes the vaults with these ids, all without any. */
  exportData(format: ExportFormat, vaultIds: string[], pin: string): Promise<ExportResult>;
}
