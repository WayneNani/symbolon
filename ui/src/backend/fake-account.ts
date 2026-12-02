import type { AccountBackend, RecoveryCodesResult, RecoverySheet } from './account-types';
import { BackendError } from './types';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** A code in the format of spec/01 (28 Crockford characters in groups of four); no real code. */
function fakeCode(seed: number): string {
  let text = '';
  for (let i = 0; i < 28; i++) {
    text += ALPHABET.charAt((seed * 7 + i * 13) % ALPHABET.length);
  }
  return text.replace(/(.{4})(?=.)/g, '$1-');
}

/** Normalises a typed code as the backend does: case, spaces and dashes do not matter. */
function normalise(code: string): string {
  return code.toUpperCase().replace(/[\s-]/g, '');
}

/** In-memory AccountBackend for tests and the preview. */
export class FakeAccount implements AccountBackend {
  /** Test hook: the next call rejects with this code. */
  fail: 'invalid' | 'unavailable' | 'quota' | null = null;
  private pending: { codes: string[]; attempts: number } | null = null;
  private serial = 0;

  constructor(
    private readonly locked: () => boolean,
    private readonly recovery: { remaining: number; total: number },
  ) {}

  private guard(): void {
    if (this.locked()) {
      this.pending = null;
      throw new BackendError('locked');
    }
    if (this.fail !== null) {
      const code = this.fail;
      this.fail = null;
      throw new BackendError(code);
    }
  }

  /** Test hook: the codes of the unsigned set, null without one. */
  pendingCodes(): string[] | null {
    return this.pending?.codes ?? null;
  }

  newRecoveryCodes(): Promise<RecoverySheet> {
    return new Promise((resolve) => {
      this.guard();
      this.serial++;
      const codes = Array.from({ length: this.recovery.total }, (_, i) => fakeCode(this.serial * 10 + i));
      this.pending = { codes, attempts: 0 };
      resolve({
        codes,
        server: 'https://vault.example.org',
        handle: 'alice',
        fingerprint: 'HX7Q-2MPA-91KD-F3RT-ZW8C',
        rpId: 'symbolon.tools',
        replaces: this.recovery.remaining,
      });
    });
  }

  confirmRecoveryCodes(code: string): Promise<RecoveryCodesResult> {
    return new Promise((resolve) => {
      this.guard();
      const p = this.pending;
      if (p === null) {
        throw new BackendError('not-found');
      }
      if (!p.codes.some((c) => normalise(c) === normalise(code))) {
        p.attempts++;
        if (p.attempts === 3) {
          this.pending = null;
        }
        resolve({ stored: false, attemptsLeft: 3 - p.attempts, removed: 0 });
        return;
      }
      this.pending = null;
      const removed = this.recovery.remaining;
      this.recovery.remaining = this.recovery.total;
      resolve({ stored: true, attemptsLeft: 0, removed });
    });
  }

  discardRecoveryCodes(): Promise<void> {
    this.pending = null;
    return Promise.resolve();
  }
}
