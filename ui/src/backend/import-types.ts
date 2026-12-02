/**
 * The import dialog of the desktop app (spec/11 IE-24, OI-103). Optional on VaultBackend: hosts without it (the
 * extension) show no import screen.
 *
 * Rules for implementations:
 * - The file is picked in the system dialog; its path never reaches the UI, only its name and the detected format.
 * - The file is parsed by the sandboxed import worker (IE-1…IE-6). A preview never carries a value of an item: only
 *   counts, titles and codes (IE-19).
 * - `importCommit` writes exactly the items of the last ready preview (minus items another device wrote meanwhile)
 *   and ends the dialog. Locking ends it as well.
 */

/** The formats of spec/11 IE-2. */
export type ImportFormat = 'kdbx' | '1pux' | 'bitwarden' | 'csv' | 'cxf' | 'ppk' | 'symbolon';

export const IMPORT_FORMATS: readonly ImportFormat[] = ['kdbx', '1pux', 'bitwarden', 'csv', 'cxf', 'ppk', 'symbolon'];

export interface ImportFile {
  name: string;
  /** The detected format; "" when nothing matched. */
  format: ImportFormat | '';
}

export interface ImportRequest {
  format: ImportFormat | 'auto';
  vaultId: string;
  /** The file's password or the export code of a Symbolon export; null for none. */
  password: string | null;
  allowDuplicates: boolean;
  /** Allows the key derivation cost the previous preview reported (IE-7). */
  confirmKdf: boolean;
}

/** The cost of an expensive key derivation (IE-7). */
export interface ImportKdf {
  kind: string;
  iterations: number;
  memoryMiB: number;
  parallelism: number;
}

/** A skipped item (or part of one) or a hint: the item's title and a code; never a value. */
export interface ImportNote {
  title: string;
  /** trash, archived, limits, empty, type, passkey-no-key, passkey, ssh-key, attachment, file, reference,
   * credential, totp, invalid, hint-load, hint-lifetime, hint-key-file, hint-destination, hint-keeagent-no-key or
   * other. */
  code: string;
  partial: boolean;
}

export type ImportProblem = 'format' | 'unsupported' | 'too-large' | 'kdf-limit' | 'restricted' | 'worker';

export interface ImportPreview {
  /** ready: the summary; password: the file needs its password (wrongPassword after a refused one); kdf: confirm
   * the cost; failed: the problem. */
  state: 'ready' | 'password' | 'kdf' | 'failed';
  format: ImportFormat;
  wrongPassword: boolean;
  kdf: ImportKdf | null;
  problem: ImportProblem | '';
  vaultId: string;
  items: number;
  types: { type: string; count: number }[];
  attachments: number;
  skips: ImportNote[];
  /** Titles of items that are already in the vault (or twice in the file) and are not imported. */
  duplicates: string[];
  hints: ImportNote[];
  /** The isolation level of the parser (IE-3). */
  isolation: string;
  /** The parser ran with reduced isolation: the UI warns. */
  reduced: boolean;
}

export interface ImportResult {
  imported: number;
  /** Items another device wrote after the preview; not written twice. */
  duplicates: number;
}

export interface ImportBackend {
  /** The system file dialog; null when the user cancelled. Rejects "invalid" for a file that is not a regular file
   * of at most 128 MiB, "unavailable" when the app cannot run the import worker. */
  chooseImportFile(): Promise<ImportFile | null>;
  /** Runs the worker on the chosen file. Rejects "not-found" without a chosen file or for an unknown vault,
   * "invalid" for a read-only vault, an unknown format, a confirmation without a reported cost or while a worker
   * runs. */
  importPreview(request: ImportRequest): Promise<ImportPreview>;
  /** Writes the items of the last ready preview; "not-found" without one. */
  importCommit(): Promise<ImportResult>;
  /** Ends the dialog. */
  cancelImport(): Promise<void>;
}
