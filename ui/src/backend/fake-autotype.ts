import type { AutoTypeBackend, AutoTypeReason, AutoTypeResult, AutoTypeStatus, ItemAutoType } from './autotype-types';
import { BackendError, type BackendErrorCode } from './types';

/** The default sequence (spec/25 TY-2). */
export const DEFAULT_SEQUENCE = '{USERNAME}{TAB}{PASSWORD}{ENTER}';

const TOKEN = /\{(USERNAME|PASSWORD|TOTP|TAB|ENTER|DELAY:[1-9][0-9]{0,3})\}/y;

/** The grammar of TY-4, simplified for the fake (no delay sums): 1…32 tokens, one value at least, no text. */
export function fakeSequenceValid(sequence: string): boolean {
  if (sequence.length > 256) {
    return false;
  }
  TOKEN.lastIndex = 0;
  let tokens = 0;
  let values = 0;
  while (TOKEN.lastIndex < sequence.length) {
    const match = TOKEN.exec(sequence);
    if (match === null) {
      return false;
    }
    const name = match[1] as string;
    if (name.startsWith('DELAY:') && Number(name.slice(6)) > 5000) {
      return false;
    }
    if (name === 'USERNAME' || name === 'PASSWORD' || name === 'TOTP') {
      values++;
    }
    tokens++;
  }
  return tokens > 0 && tokens <= 32 && values > 0;
}

/**
 * In-memory AutoTypeBackend for tests and the preview. It types nothing: a run resolves after a pending promise the
 * test controls (`finish`), or at once with `typed` when none is held.
 */
export class FakeAutoType implements AutoTypeBackend {
  /** The items the fake has run, in order. */
  readonly runs: string[] = [];
  /** Test hook: hold runs until `finish` is called. */
  hold = false;
  private enabled = false;
  private readonly sequences = new Map<string, string>();
  private readonly failures = new Map<keyof AutoTypeBackend, BackendErrorCode>();
  private pending: ((result: AutoTypeResult) => void) | null = null;

  constructor(
    private readonly locked: () => boolean,
    private readonly hasItem: (itemId: string) => boolean,
    private readonly reason: AutoTypeReason = '',
  ) {}

  /** Test hook: the next call of `method` rejects with `code`. */
  failNext(method: keyof AutoTypeBackend, code: BackendErrorCode): void {
    this.failures.set(method, code);
  }

  /** Test hook: ends a held run with `result`. */
  finish(result: AutoTypeResult): void {
    const done = this.pending;
    this.pending = null;
    done?.(result);
  }

  getStatus(): Promise<AutoTypeStatus> {
    return this.exec('getStatus', () => ({
      enabled: this.enabled,
      available: this.reason === '',
      reason: this.reason,
      defaultSequence: DEFAULT_SEQUENCE,
      countdownSeconds: 3,
    }));
  }

  setEnabled(enabled: boolean): Promise<void> {
    return this.exec('setEnabled', () => {
      this.enabled = enabled;
    });
  }

  getItem(itemId: string): Promise<ItemAutoType> {
    return this.exec('getItem', () => {
      this.item(itemId);
      const sequence = this.sequences.get(itemId);
      return sequence === undefined ? { sequence: DEFAULT_SEQUENCE, custom: false } : { sequence, custom: true };
    });
  }

  setItem(itemId: string, sequence: string): Promise<void> {
    return this.exec('setItem', () => {
      this.item(itemId);
      const next = sequence === '' ? DEFAULT_SEQUENCE : sequence;
      if (!fakeSequenceValid(next)) {
        throw new BackendError('invalid');
      }
      if (next === DEFAULT_SEQUENCE) {
        this.sequences.delete(itemId);
      } else {
        this.sequences.set(itemId, next);
      }
    });
  }

  run(itemId: string): Promise<AutoTypeResult> {
    const failure = this.take('run');
    if (failure !== undefined) {
      return Promise.reject(new BackendError(failure));
    }
    const refusal = this.refusal(itemId);
    if (refusal !== undefined) {
      return Promise.reject(new BackendError(refusal));
    }
    this.runs.push(itemId);
    if (!this.hold) {
      return Promise.resolve({ outcome: 'typed', reason: '', tokens: 4 });
    }
    return new Promise((resolve) => {
      this.pending = resolve;
    });
  }

  cancel(): Promise<void> {
    return this.exec('cancel', () => {
      this.finish({ outcome: 'aborted', reason: 'cancelled', tokens: 0 });
    });
  }

  /** Why a run is refused before it starts, if it is. */
  private refusal(itemId: string): BackendErrorCode | undefined {
    if (this.locked()) {
      return 'locked';
    }
    if (!this.hasItem(itemId)) {
      return 'not-found';
    }
    if (!this.enabled || this.reason !== '') {
      return 'unavailable';
    }
    return this.pending === null ? undefined : 'invalid';
  }

  private item(itemId: string): void {
    if (this.locked()) {
      throw new BackendError('locked');
    }
    if (!this.hasItem(itemId)) {
      throw new BackendError('not-found');
    }
  }

  private take(method: keyof AutoTypeBackend): BackendErrorCode | undefined {
    const failure = this.failures.get(method);
    this.failures.delete(method);
    return failure;
  }

  private exec<T>(method: keyof AutoTypeBackend, body: () => T): Promise<T> {
    const failure = this.take(method);
    if (failure !== undefined) {
      return Promise.reject(new BackendError(failure));
    }
    return new Promise<T>((resolve) => {
      resolve(body());
    });
  }
}
