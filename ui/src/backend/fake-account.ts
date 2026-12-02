import type {
  AccountBackend,
  AccountInfo,
  AccountRequest,
  DeletionBlocker,
  DeletionResult,
  ConfirmRequestView,
  RecoveryCheck,
  RecoveryCodesResult,
  RecoveryRequest,
  RecoverySheet,
} from './account-types';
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

/** The recovery code the fake accepts in finishRecovery. */
export const FAKE_RECOVERY_CODE = fakeCode(1);
/** The confirmation code the fake shows and the request it names. */
export const FAKE_CONFIRM_CODE = 'Q7RM-2KXA-W9PD-4HCT-LN3E-V6';
export const FAKE_CONFIRM_REQUEST: ConfirmRequestView = {
  deviceId: 'd-tablet',
  deviceName: 'Tablet',
  addedById: 'r-1',
  addedByName: 'recovery code',
  addedByKind: 'recovery',
};

/** What the fake account needs of the FakeBackend. */
export interface FakeAccountHost {
  locked(): boolean;
  /** Whether the installation holds no device yet. */
  isNew(): boolean;
  /** The installation joined (created: confirmed; recovered: unconfirmed) and is unlocked. */
  joined(confirmed: boolean): void;
  /** This device was confirmed. */
  confirmed(): void;
  /** The account was deleted: the installation holds no device any more and is locked. */
  deleted(): void;
  recovery: { remaining: number; total: number };
}

/** The account of the fake. */
export const FAKE_ACCOUNT: AccountInfo = { handle: 'alice', server: 'https://vault.example.org', device: 'Laptop' };

/** In-memory AccountBackend for tests and the preview. */
export class FakeAccount implements AccountBackend {
  /** Test hook: the next call rejects with this code. */
  fail: 'invalid' | 'unavailable' | 'quota' | 'rp-mismatch' | 'not-found' | null = null;
  private pending: { codes: string[]; attempts: number } | null = null;
  private serial = 0;
  private onboarding: 'create' | 'recover' | null = null;
  private wait: {
    resolve: () => void;
    reject: (error: BackendError) => void;
  } | null = null;
  private confirming = false;
  /** Test hook: what keeps the account from being deleted (AD-4). */
  blockers: DeletionBlocker[] = [];
  /** Test hook: the local data cannot be removed after the deletion. */
  localLeft = false;

  constructor(private readonly host: FakeAccountHost) {}

  private get recovery(): { remaining: number; total: number } {
    return this.host.recovery;
  }

  private locked(): boolean {
    return this.host.locked();
  }

  private failed(): void {
    if (this.fail !== null) {
      const code = this.fail;
      this.fail = null;
      throw new BackendError(code);
    }
  }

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

  getAccount(): Promise<AccountInfo> {
    return new Promise((resolve) => {
      this.guard();
      resolve({ ...FAKE_ACCOUNT });
    });
  }

  deleteAccount(handle: string): Promise<DeletionResult> {
    return new Promise((resolve) => {
      this.guard();
      if (handle !== FAKE_ACCOUNT.handle) {
        throw new BackendError('invalid');
      }
      if (this.blockers.length > 0) {
        resolve({ deleted: false, blockers: [...this.blockers], localRemoved: false });
        return;
      }
      this.host.deleted();
      resolve({ deleted: true, blockers: [], localRemoved: !this.localLeft });
    });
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

  private sheet(codes: string[], server: string, handle: string, rpId: string, replaces: number): RecoverySheet {
    return {
      codes,
      server,
      handle,
      fingerprint: 'HX7Q-2MPA-91KD-F3RT-ZW8C',
      rpId,
      replaces,
    };
  }

  /** Checks the setup inputs as the backend does. */
  private checkJoin(request: { server: string; handle: string; deviceName: string; rpId: string }): string {
    this.failed();
    if (!this.host.isNew()) {
      throw new BackendError('invalid');
    }
    const complete = request.handle.trim() !== '' && request.deviceName.trim() !== '';
    if (!complete || !request.server.startsWith('https://')) {
      throw new BackendError('invalid');
    }
    const rpId = request.rpId.trim() === '' ? 'symbolon.tools' : request.rpId.trim();
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(rpId)) {
      throw new BackendError('invalid');
    }
    return rpId;
  }

  startAccount(request: AccountRequest): Promise<RecoverySheet> {
    return new Promise((resolve) => {
      const rpId = this.checkJoin(request);
      if (request.invite.trim() === '') {
        throw new BackendError('invalid');
      }
      this.serial++;
      const codes = Array.from({ length: 8 }, (_, i) => fakeCode(this.serial * 10 + i));
      this.pending = { codes, attempts: 0 };
      this.onboarding = 'create';
      resolve(this.sheet(codes, request.server.trim(), request.handle.trim(), rpId, 0));
    });
  }

  confirmAccount(code: string): Promise<RecoveryCodesResult> {
    return new Promise((resolve) => {
      this.failed();
      const p = this.pending;
      if (this.onboarding !== 'create' || p === null) {
        throw new BackendError('not-found');
      }
      if (!p.codes.some((c) => normalise(c) === normalise(code))) {
        p.attempts++;
        if (p.attempts === 3) {
          this.pending = null;
          this.onboarding = null;
        }
        resolve({ stored: false, attemptsLeft: 3 - p.attempts, removed: 0 });
        return;
      }
      this.pending = null;
      this.onboarding = null;
      this.recovery.remaining = this.recovery.total;
      this.host.joined(true);
      resolve({ stored: true, attemptsLeft: 0, removed: 0 });
    });
  }

  startRecovery(request: RecoveryRequest): Promise<RecoveryCheck> {
    return new Promise((resolve) => {
      this.checkJoin(request);
      this.onboarding = 'recover';
      resolve({ fingerprint: 'HX7Q-2MPA-91KD-F3RT-ZW8C' });
    });
  }

  finishRecovery(code: string): Promise<void> {
    return new Promise((resolve) => {
      this.failed();
      if (this.onboarding !== 'recover') {
        throw new BackendError('not-found');
      }
      if (normalise(code) !== normalise(FAKE_RECOVERY_CODE)) {
        throw new BackendError('invalid');
      }
      this.onboarding = null;
      this.host.joined(false);
      resolve();
    });
  }

  cancelSetup(): Promise<void> {
    this.onboarding = null;
    this.pending = null;
    return Promise.resolve();
  }

  /** Test hook: a confirmed device answered; a running awaitConfirmation resolves. */
  approveFromOtherDevice(): void {
    const w = this.wait;
    if (w === null) {
      throw new Error('no confirmation waits');
    }
    this.wait = null;
    this.confirming = false;
    this.recovery.remaining = Math.max(this.recovery.remaining - 1, 0);
    this.host.confirmed();
    w.resolve();
  }

  startConfirmation(): Promise<{ code: string }> {
    return new Promise((resolve) => {
      this.guard();
      this.confirming = true;
      resolve({ code: FAKE_CONFIRM_CODE });
    });
  }

  awaitConfirmation(): Promise<void> {
    return new Promise((resolve, reject) => {
      this.guard();
      if (!this.confirming || this.wait !== null) {
        throw new BackendError('invalid');
      }
      this.wait = { resolve, reject };
    });
  }

  cancelConfirmation(): Promise<void> {
    this.confirming = false;
    const w = this.wait;
    this.wait = null;
    w?.reject(new BackendError('cancelled'));
    return Promise.resolve();
  }

  getConfirmationRequest(code: string): Promise<ConfirmRequestView> {
    return new Promise((resolve) => {
      this.guard();
      if (normalise(code) !== normalise(FAKE_CONFIRM_CODE)) {
        throw new BackendError('not-found');
      }
      resolve({ ...FAKE_CONFIRM_REQUEST });
    });
  }

  /** Every confirmation this device approved (test hook). */
  readonly approved: string[] = [];

  approveConfirmation(code: string, deviceId: string): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      if (normalise(code) !== normalise(FAKE_CONFIRM_CODE)) {
        throw new BackendError('not-found');
      }
      if (deviceId !== FAKE_CONFIRM_REQUEST.deviceId) {
        throw new BackendError('integrity');
      }
      this.approved.push(deviceId);
      resolve();
    });
  }
}
