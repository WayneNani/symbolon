import type {
  ImportBackend,
  ImportFile,
  ImportFormat,
  ImportKdf,
  ImportNote,
  ImportPreview,
  ImportProblem,
  ImportRequest,
  ImportResult,
} from './import-types';
import { BackendError, type BackendErrorCode, type VaultSummary } from './types';

/** A file the fake's dialog picks: what the worker would find in it. */
export interface FakeImportFile {
  name: string;
  format: ImportFormat | '';
  /** The file's password or export code; undefined for none. */
  password?: string;
  /** An expensive key derivation to confirm. */
  kdf?: ImportKdf;
  /** The worker fails with this problem. */
  problem?: ImportProblem;
  titles: string[];
  types?: { type: string; count: number }[];
  attachments?: number;
  skips?: ImportNote[];
  hints?: ImportNote[];
  reduced?: boolean;
}

/** The sample file of the preview: a KeePass database with a password and a few notes. */
export const SAMPLE_IMPORT: FakeImportFile = {
  name: 'Passwoerter.kdbx',
  format: 'kdbx',
  password: 'kiefer',
  titles: ['Mail', 'Router', 'Zeitung', 'Server (SSH)'],
  types: [
    { type: 'login', count: 2 },
    { type: 'ssh-key', count: 1 },
  ],
  attachments: 1,
  skips: [{ title: 'Alter Zugang', code: 'trash', partial: false }],
  hints: [{ title: 'Server (SSH)', code: 'hint-load', partial: false }],
};

export interface FakeImportHost {
  locked(): boolean;
  vaults(): VaultSummary[];
  /** Titles of the live items of a vault. */
  titles(vaultId: string): string[];
  /** Adds notes with these titles to a vault. */
  add(vaultId: string, titles: string[]): void;
}

const ISOLATION = 'namespaces, empty root, no capabilities, landlock v6, seccomp, no-new-privs, limits, parsing thread only';

/** In-memory ImportBackend for tests and the preview (spec/11 IE-24): duplicates are compared by title only. */
export class FakeImport implements ImportBackend {
  /** Test hook: the next call rejects with this code. */
  fail: BackendErrorCode | null = null;
  /** Test hook: the file the next dialog picks; null cancels the dialog. */
  next: FakeImportFile | null = SAMPLE_IMPORT;
  private file: FakeImportFile | null = null;
  private reported = false;
  private ready: { vaultId: string; titles: string[]; allowDuplicates: boolean } | null = null;

  constructor(private readonly host: FakeImportHost) {}

  private guard(): void {
    if (this.host.locked()) {
      this.file = null;
      this.ready = null;
      throw new BackendError('locked');
    }
    if (this.fail !== null) {
      const code = this.fail;
      this.fail = null;
      throw new BackendError(code);
    }
  }

  chooseImportFile(): Promise<ImportFile | null> {
    return new Promise((resolve) => {
      this.guard();
      if (this.next === null) {
        resolve(null);
        return;
      }
      this.file = this.next;
      this.reported = false;
      this.ready = null;
      resolve({ name: this.file.name, format: this.file.format });
    });
  }

  importPreview(request: ImportRequest): Promise<ImportPreview> {
    return new Promise((resolve) => {
      this.guard();
      const file = this.file;
      const vault = this.host.vaults().find((v) => v.id === request.vaultId);
      if (file === null || vault === undefined) {
        throw new BackendError('not-found');
      }
      const format = request.format === 'auto' ? file.format : request.format;
      if (!vault.writable || format === '' || (request.confirmKdf && !this.reported)) {
        throw new BackendError('invalid');
      }
      this.ready = null;
      const base: ImportPreview = {
        state: 'ready',
        format,
        wrongPassword: false,
        kdf: null,
        problem: '',
        vaultId: vault.id,
        items: 0,
        types: [],
        attachments: 0,
        skips: [],
        duplicates: [],
        hints: [],
        isolation: '',
        reduced: false,
      };
      if (file.problem !== undefined) {
        resolve({ ...base, state: 'failed', problem: file.problem });
        return;
      }
      if (file.password !== undefined && request.password !== file.password) {
        resolve({ ...base, state: 'password', wrongPassword: request.password !== null });
        return;
      }
      if (file.kdf !== undefined && !(request.confirmKdf && this.reported)) {
        this.reported = true;
        resolve({ ...base, state: 'kdf', kdf: file.kdf });
        return;
      }
      this.reported = false;
      const existing = new Set(this.host.titles(vault.id));
      const titles = file.titles.filter((t) => request.allowDuplicates || !existing.has(t));
      this.ready = { vaultId: vault.id, titles, allowDuplicates: request.allowDuplicates };
      resolve({
        ...base,
        items: titles.length,
        types: file.types ?? [{ type: 'login', count: titles.length }],
        attachments: file.attachments ?? 0,
        skips: file.skips ?? [],
        duplicates: file.titles.filter((t) => !titles.includes(t)),
        hints: file.hints ?? [],
        isolation: file.reduced === true ? 'reduced (no-new-privs, limits; not isolated: files)' : ISOLATION,
        reduced: file.reduced === true,
      });
    });
  }

  importCommit(): Promise<ImportResult> {
    return new Promise((resolve) => {
      this.guard();
      const ready = this.ready;
      if (ready === null) {
        throw new BackendError('not-found');
      }
      this.ready = null;
      this.file = null;
      const existing = new Set(this.host.titles(ready.vaultId));
      const titles = ready.titles.filter((t) => ready.allowDuplicates || !existing.has(t));
      this.host.add(ready.vaultId, titles);
      resolve({ imported: titles.length, duplicates: ready.titles.length - titles.length });
    });
  }

  cancelImport(): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      this.file = null;
      this.ready = null;
      resolve();
    });
  }
}
