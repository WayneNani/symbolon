import type {
  BrowserBackend,
  BrowserExtension,
  BrowserPairingAnswer,
  BrowserPairingRequest,
  BrowserRelease,
  BrowserReleaseLog,
  PasskeyDismissal,
  PasskeyPrompt,
} from './browser-types';
import { BackendError, type BackendErrorCode } from './types';

/** The codes of the fake's pairing (examples, no cryptography). */
export const FAKE_EXTENSION_CODE = '48213907';
export const FAKE_APP_CODE = '615204';

/** In-memory BrowserBackend for tests and the preview: one dialog at a time and a list of pairings. */
export class FakeBrowser implements BrowserBackend {
  private dialog: BrowserPairingRequest | null = null;
  private extensions: BrowserExtension[] = [];
  private releases = new Map<string, BrowserReleaseLog>();
  private readonly listeners = new Set<() => void>();
  private sequence = 0;
  /** Test hook: the next listExtensions rejects with this code. */
  failList: 'integrity' | null = null;

  /** Test hook: the command of getSetup. */
  setup = '/usr/bin/symbolon-nm install';
  /** The command that copySetup copied last. */
  copied = '';

  private prompt: PasskeyPrompt | null = null;
  private readonly passkeyListeners = new Set<() => void>();
  /** Test hook: the codes with which confirming or saving a passkey rejects next. The prompt stays open. */
  failPasskey: BackendErrorCode[] = [];
  /** Test hook: confirming and saving wait for it, as for the server; the user can leave the prompt meanwhile. */
  passkeyWait: Promise<void> | null = null;
  /** What the user answered: ["confirm", item, credential, pin], ["save", target, pin] or ["dismiss", result] (test hook). */
  readonly passkeyAnswers: string[][] = [];

  constructor(private readonly now: () => number = Date.now) {}

  getSetup(): Promise<string> {
    return Promise.resolve(this.setup);
  }

  copySetup(): Promise<void> {
    this.copied = this.setup;
    return Promise.resolve();
  }

  /** Test hook: an extension asks to pair (as after its reveal). */
  request(caller = 'symbolon@symbolon.space', browser = 'firefox', program = '/usr/lib/firefox/firefox'): string {
    this.sequence++;
    this.dialog = {
      id: String(this.sequence),
      browser,
      caller,
      program,
      triesLeft: 3,
      expiresAt: new Date(this.now() + 120_000).toISOString(),
    };
    this.emit();
    return this.dialog.id;
  }

  /** Test hook: the backend ends the dialog (timeout, lock). */
  expire(): void {
    this.dialog = null;
    this.emit();
  }

  /** Test hook: a paired extension. */
  addExtension(extension: BrowserExtension): void {
    this.extensions.push(extension);
  }

  /** Test hook: a release to a pairing (newest first in the log); since marks a replaced log. */
  release(id: string, release: BrowserRelease, since: string | null = null): void {
    const log = this.releases.get(id) ?? { since, releases: [] };
    this.releases.set(id, { since, releases: [release, ...log.releases] });
  }

  getPairing(): Promise<BrowserPairingRequest | null> {
    return Promise.resolve(this.dialog === null ? null : { ...this.dialog });
  }

  answerPairing(id: string, code: string): Promise<BrowserPairingAnswer> {
    const d = this.dialog;
    if (d?.id !== id) {
      return Promise.reject(new BackendError('not-found'));
    }
    if (code.replace(/\s/g, '') !== FAKE_EXTENSION_CODE) {
      d.triesLeft--;
      if (d.triesLeft === 0) {
        this.dialog = null;
        this.emit();
      }
      return Promise.resolve({ paired: false, code: '', triesLeft: d.triesLeft });
    }
    this.dialog = null;
    this.extensions.push({ id: `p${String(this.sequence)}`, browser: d.browser, caller: d.caller, created: new Date(this.now()).toISOString() });
    this.emit();
    return Promise.resolve({ paired: true, code: FAKE_APP_CODE, triesLeft: d.triesLeft });
  }

  denyPairing(id: string): Promise<void> {
    if (this.dialog?.id !== id) {
      return Promise.reject(new BackendError('not-found'));
    }
    this.dialog = null;
    this.emit();
    return Promise.resolve();
  }

  listExtensions(): Promise<BrowserExtension[]> {
    if (this.failList !== null) {
      const code = this.failList;
      this.failList = null;
      return Promise.reject(new BackendError(code));
    }
    return Promise.resolve(this.extensions.map((e) => ({ ...e })));
  }

  removeExtension(id: string): Promise<void> {
    const before = this.extensions.length;
    this.extensions = this.extensions.filter((e) => e.id !== id);
    this.releases.delete(id);
    if (this.extensions.length === before) {
      return Promise.reject(new BackendError('not-found'));
    }
    return Promise.resolve();
  }

  listReleases(id: string): Promise<BrowserReleaseLog> {
    if (!this.extensions.some((e) => e.id === id)) {
      return Promise.reject(new BackendError('not-found'));
    }
    const log = this.releases.get(id) ?? { since: null, releases: [] };
    return Promise.resolve(structuredClone(log));
  }

  onPairing(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** Test hook: what the app shows for a page; null when the request ended. */
  showPasskey(prompt: PasskeyPrompt | null): void {
    this.prompt = prompt;
    for (const listener of this.passkeyListeners) {
      listener();
    }
  }

  getPasskey(): Promise<PasskeyPrompt | null> {
    return Promise.resolve(this.prompt);
  }

  private async answerPasskey(id: string, answer: string[]): Promise<void> {
    if (this.prompt?.id !== id) {
      throw new BackendError('not-found');
    }
    this.passkeyAnswers.push(answer);
    if (answer[0] !== 'dismiss') {
      await this.passkeyWait;
      const code = this.failPasskey.shift();
      if (code !== undefined) {
        throw new BackendError(code);
      }
    }
    this.showPasskey(null);
  }

  confirmPasskey(id: string, itemId: string, credentialId: string, pin: string): Promise<void> {
    return this.answerPasskey(id, ['confirm', itemId, credentialId, pin]);
  }

  savePasskey(id: string, target: string, pin: string): Promise<void> {
    return this.answerPasskey(id, ['save', target, pin]);
  }

  dismissPasskey(id: string, result: PasskeyDismissal): Promise<void> {
    return this.answerPasskey(id, ['dismiss', result]);
  }

  onPasskey(listener: () => void): () => void {
    this.passkeyListeners.add(listener);
    return () => {
      this.passkeyListeners.delete(listener);
    };
  }

  private emit(): void {
    for (const listener of this.listeners) {
      listener();
    }
  }
}
