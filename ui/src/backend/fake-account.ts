import type {
  AccountBackend,
  AccountHistory,
  AccountInfo,
  AccountRequest,
  DeletionBlocker,
  DeletionResult,
  ConfirmRequestView,
  KeySetup,
  RecoveryCheck,
  RecoveryCodesResult,
  RecoveryRequest,
  RecoverySheet,
} from './account-types';
import type { FakeAnchoredKey, FakeSetupState } from './fake-securitykey';
import { fakeName } from './fake-settings';
import { BackendError, type PairingCode, type PairingRequest } from './types';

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

const once = { count: 1, addedAt: '2026-03-01T10:00:00Z', addedBy: '', removedAt: null, current: false };

/** The history of an account that was recovered with a code after the laptop was lost. */
export const FAKE_HISTORY: AccountHistory = {
  head: 'h1',
  own: 'exact',
  authorities: [
    { ...once, name: 'Laptop', kind: 'device' },
    { ...once, name: 'recovery code', kind: 'recovery', count: 8, addedBy: 'Laptop' },
    { ...once, name: 'Tablet', kind: 'device', addedAt: '2026-04-02T10:00:00Z', addedBy: 'Laptop', removedAt: '2026-05-01T10:00:00Z' },
    { ...once, name: 'Neuer PC', kind: 'device', addedAt: '2026-12-01T10:00:00Z', addedBy: 'recovery code', current: true },
  ],
};

/** The most keys of one device (spec/07 KS-9), as FAKE_MAX_KEYS. */
const MAX_SETUP_KEYS = 4;

/**
 * A running setup with keys (spec/05 §1.1): an account creation, a pairing, a recovery (the last paragraph of §1.1) or
 * a sign-in with a key (SK-7), its inputs and anchored keys; finished once the sheet showed or the pairing code was
 * handed out.
 */
interface KeySetupState {
  purpose: 'create' | 'pair' | 'recover' | 'signin';
  keys: FakeAnchoredKey[];
  finished: boolean;
  server: string;
  handle: string;
  rpId: string;
  /** The user chose "protect only this device" (spec/05 §1.1 step 1). */
  deviceOnly: boolean;
}

/** What an account creation with keys needs of the security keys (FakeSecurityKey). */
export interface FakeSetupKeys {
  /** Anchors the connected key: a ceremony that rejects like one (PIN, the key's test hook). */
  anchor(pin: string): FakeAnchoredKey;
  /**
   * Signs in with the connected key (spec/05 SK-7): a ceremony that rejects like one (PIN, the key's test hook;
   * "security-key-unknown" when the key is no passkey of the account).
   */
  signIn(pin: string): void;
  /** Stores the keys as the device's only way in, the state of the server step and the choice of step 1. */
  storeSetup(keys: readonly FakeAnchoredKey[], setup: FakeSetupState, deviceOnly: boolean): void;
  /** Discards a refused stored setup; whether there was one. */
  discardSetup(): boolean;
}

/** What the fake account needs of the FakeBackend. */
export interface FakeAccountHost {
  /** The security keys of the app; undefined: the app cannot reach keys (beginKeySetup rejects "unavailable"). */
  keys?: FakeSetupKeys | undefined;
  /** Whether the installation has a key store (07 §2.4); without one a recovery needs keys. */
  keyStore(): boolean;
  /** The installation has a TPM. */
  tpm: boolean;
  /** Keeps the key of a new device in the TPM if the user gave a PIN. */
  protect(pin: string | undefined): void;
  /** A pairing with keys started its rendezvous: the installation waits for the other device; returns the code. */
  pairing(): string;
  /** A setup with keys is stored but not at the server: the installation holds a device and stays locked. */
  stored(): void;
  /** A stored setup was discarded: the installation holds no device any more. */
  discarded(): void;
  locked(): boolean;
  /** Whether the installation holds no device yet. */
  isNew(): boolean;
  /** The installation joined (created: confirmed; recovered: unconfirmed) and is unlocked. */
  joined(confirmed: boolean): void;
  /** This device was confirmed. */
  confirmed(): void;
  /** Gives up the missing client state; false when it is there. */
  newState(): boolean;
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
  /** The inputs of the running recovery. */
  private recovering: { server: string; handle: string; rpId: string } | null = null;
  /** The running account creation with keys; finished once its sheet was shown. */
  private keySetup: KeySetupState | null = null;
  /**
   * Test hook: how the server answers the next account creation with keys in confirmAccount (spec/05 §1.1 step 6):
   * the setup is stored either way, and the backend stays locked.
   */
  server: 'unavailable' | 'setup-refused' | null = null;
  /**
   * Test hook: how the server answers the next sign-in with a key (spec/05 SK-7) after the touch: "unavailable" keeps
   * the anchored keys for another try, "integrity" (the server lied, LC-2) drops them.
   */
  signInServer: 'unavailable' | 'integrity' | null = null;
  private wait: {
    resolve: () => void;
    reject: (error: BackendError) => void;
  } | null = null;
  private confirming = false;
  /** Test hook: what keeps the account from being deleted (AD-4). */
  blockers: DeletionBlocker[] = [];
  /** Test hook: the device is too new to delete the account before this time (AD-1). */
  allowedFrom: string | null = null;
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
        resolve({ deleted: false, blockers: [...this.blockers], allowedFrom: null, localRemoved: false });
        return;
      }
      if (this.allowedFrom !== null) {
        resolve({ deleted: false, blockers: [], allowedFrom: this.allowedFrom, localRemoved: false });
        return;
      }
      this.host.deleted();
      resolve({ deleted: true, blockers: [], allowedFrom: null, localRemoved: !this.localLeft });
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
        rpId: 'symbolon.space',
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
    const rpId = request.rpId.trim() === '' ? 'symbolon.space' : request.rpId.trim();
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
      this.host.protect(request.tpmPin);
      this.serial++;
      const codes = Array.from({ length: 8 }, (_, i) => fakeCode(this.serial * 10 + i));
      this.pending = { codes, attempts: 0 };
      this.onboarding = 'create';
      this.keySetup = null;
      resolve(this.sheet(codes, request.server.trim(), request.handle.trim(), rpId, 0));
    });
  }

  /** Whether the account has a security key to sign in with (test hook). */
  accountKey = true;

  private keyState(): KeySetup {
    const keys = this.keySetup?.keys ?? [];
    const hardware = keys.length > 0 && keys.every((k) => k.model !== '');
    return {
      keys: keys.map((k) => ({ id: k.id, name: k.name, confirmed: k.model !== '', model: k.model })),
      max: MAX_SETUP_KEYS,
      storage: hardware ? 'hardware' : 'software',
    };
  }

  /** The running setup with keys (of that purpose) that has no sheet or pairing code yet. */
  private openKeySetup(purpose?: KeySetupState['purpose']): KeySetupState {
    const setup = this.keySetup;
    if (setup === null || setup.finished || (purpose !== undefined && setup.purpose !== purpose)) {
      throw new BackendError('not-found');
    }
    return setup;
  }

  beginKeySetup(request: AccountRequest, deviceOnly: boolean): Promise<KeySetup> {
    return new Promise((resolve) => {
      if (this.host.keys === undefined) {
        throw new BackendError('unavailable');
      }
      const rpId = this.checkJoin(request);
      if (request.invite.trim() === '') {
        throw new BackendError('invalid');
      }
      this.pending = null;
      this.onboarding = null;
      this.keySetup = {
        purpose: 'create',
        keys: [],
        finished: false,
        server: request.server.trim(),
        handle: request.handle.trim(),
        rpId,
        deviceOnly,
      };
      resolve(this.keyState());
    });
  }

  beginKeyPairing(request: PairingRequest, deviceOnly: boolean): Promise<KeySetup> {
    return new Promise((resolve) => {
      if (this.host.keys === undefined) {
        throw new BackendError('unavailable');
      }
      const rpId = this.checkJoin(request);
      this.pending = null;
      this.onboarding = null;
      this.keySetup = {
        purpose: 'pair',
        keys: [],
        finished: false,
        server: request.server.trim(),
        handle: request.handle.trim(),
        rpId,
        deviceOnly,
      };
      resolve(this.keyState());
    });
  }

  startKeyPairing(): Promise<PairingCode> {
    return new Promise((resolve) => {
      this.failed();
      const setup = this.openKeySetup('pair');
      if (setup.keys.length === 0) {
        throw new BackendError('invalid');
      }
      setup.finished = true;
      resolve({ code: this.host.pairing() });
    });
  }

  /**
   * The pairing ended (FakeBackend.approvePairing or cancelPairing): a pairing with keys stores its keys as the
   * device's only way in once the other device accepted (they become keys to the account by registerKeyAuthority).
   */
  pairingEnded(paired: boolean): void {
    const setup = this.keySetup;
    if (setup?.purpose !== 'pair') {
      return;
    }
    this.keySetup = null;
    if (paired) {
      this.host.keys?.storeSetup(setup.keys, 'done', setup.deviceOnly);
    }
  }

  enrollSetupKey(pin: string): Promise<KeySetup> {
    return new Promise((resolve) => {
      this.failed();
      const setup = this.openKeySetup();
      if (setup.keys.length >= MAX_SETUP_KEYS || this.host.keys === undefined) {
        throw new BackendError('invalid');
      }
      setup.keys.push(this.host.keys.anchor(pin));
      resolve(this.keyState());
    });
  }

  nameSetupKey(id: string, name: string): Promise<KeySetup> {
    return new Promise((resolve) => {
      const key = this.openKeySetup().keys.find((k) => k.id === id);
      if (key === undefined) {
        throw new BackendError('not-found');
      }
      key.name = name.trim() === '' ? '' : fakeName(name);
      resolve(this.keyState());
    });
  }

  removeSetupKey(id: string): Promise<KeySetup> {
    return new Promise((resolve) => {
      const setup = this.openKeySetup();
      const index = setup.keys.findIndex((k) => k.id === id);
      if (index < 0) {
        throw new BackendError('not-found');
      }
      setup.keys.splice(index, 1);
      resolve(this.keyState());
    });
  }

  finishKeySetup(): Promise<RecoverySheet> {
    return new Promise((resolve) => {
      this.failed();
      const setup = this.openKeySetup('create');
      if (setup.keys.length === 0) {
        throw new BackendError('invalid');
      }
      setup.finished = true;
      this.serial++;
      const codes = Array.from({ length: 8 }, (_, i) => fakeCode(this.serial * 10 + i));
      this.pending = { codes, attempts: 0 };
      this.onboarding = 'create';
      resolve(this.sheet(codes, setup.server, setup.handle, setup.rpId, 0));
    });
  }

  /**
   * Stores the setup with keys, then creates the account at the server (spec/05 §1.1 steps 5 and 6): with the test
   * hook `server` set, the setup stays stored and locked and the call rejects.
   */
  private createKeyAccount(setup: KeySetupState): void {
    const answer = this.server;
    this.server = null;
    if (answer !== null) {
      this.host.keys?.storeSetup(setup.keys, answer === 'setup-refused' ? 'refused' : 'pending', setup.deviceOnly);
      this.host.stored();
      throw new BackendError(answer);
    }
    this.host.keys?.storeSetup(setup.keys, 'done', setup.deviceOnly);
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
          this.keySetup = null;
        }
        resolve({ stored: false, attemptsLeft: 3 - p.attempts, removed: 0 });
        return;
      }
      const setup = this.keySetup;
      this.pending = null;
      this.onboarding = null;
      this.keySetup = null;
      this.recovery.remaining = this.recovery.total;
      if (setup !== null) {
        this.createKeyAccount(setup);
      }
      this.host.joined(true);
      resolve({ stored: true, attemptsLeft: 0, removed: 0 });
    });
  }

  startRecovery(request: RecoveryRequest): Promise<RecoveryCheck> {
    return new Promise((resolve) => {
      const rpId = this.checkJoin(request);
      if (!this.host.keyStore() && this.host.keys === undefined && !this.host.tpm) {
        throw new BackendError('unavailable');
      }
      this.onboarding = 'recover';
      this.keySetup = null;
      this.recovering = { server: request.server.trim(), handle: request.handle.trim(), rpId };
      resolve({ fingerprint: 'HX7Q-2MPA-91KD-F3RT-ZW8C' });
    });
  }

  recoverWithKeys(deviceOnly: boolean): Promise<KeySetup> {
    return new Promise((resolve) => {
      this.failed();
      if (this.host.keys === undefined) {
        throw new BackendError('unavailable');
      }
      const recovering = this.recovering;
      if (this.onboarding !== 'recover' || recovering === null) {
        throw new BackendError('not-found');
      }
      this.keySetup = { purpose: 'recover', keys: [], finished: false, ...recovering, deviceOnly };
      resolve(this.keyState());
    });
  }

  finishRecovery(code: string, tpmPin?: string): Promise<void> {
    return new Promise((resolve) => {
      this.failed();
      if (this.onboarding !== 'recover') {
        throw new BackendError('not-found');
      }
      const setup = this.keySetup?.purpose === 'recover' ? this.keySetup : null;
      if (setup === null && tpmPin === undefined && !this.host.keyStore()) {
        throw new BackendError('unavailable');
      }
      if (setup?.keys.length === 0) {
        throw new BackendError('invalid');
      }
      if (normalise(code) !== normalise(FAKE_RECOVERY_CODE)) {
        throw new BackendError('invalid');
      }
      this.host.protect(tpmPin);
      this.onboarding = null;
      this.recovering = null;
      this.keySetup = null;
      if (setup !== null) {
        this.host.keys?.storeSetup(setup.keys, 'done', setup.deviceOnly);
      }
      this.host.joined(false);
      resolve();
    });
  }

  beginKeySignIn(request: RecoveryRequest, deviceOnly: boolean): Promise<KeySetup> {
    return new Promise((resolve) => {
      if (this.host.keys === undefined) {
        throw new BackendError('unavailable');
      }
      const rpId = this.checkJoin(request);
      this.pending = null;
      this.onboarding = null;
      this.recovering = null;
      if (!this.accountKey) {
        throw new BackendError('no-account-key');
      }
      this.keySetup = {
        purpose: 'signin',
        keys: [],
        finished: false,
        server: request.server.trim(),
        handle: request.handle.trim(),
        rpId,
        deviceOnly,
      };
      resolve(this.keyState());
    });
  }

  finishKeySignIn(pin: string): Promise<void> {
    return new Promise((resolve) => {
      this.failed();
      const setup = this.openKeySetup('signin');
      if (setup.keys.length === 0) {
        throw new BackendError('invalid');
      }
      this.host.keys?.signIn(pin); // beginKeySignIn checked the keys
      const answer = this.signInServer;
      this.signInServer = null;
      if (answer === 'integrity') {
        this.keySetup = null;
      }
      if (answer !== null) {
        throw new BackendError(answer);
      }
      this.keySetup = null;
      this.host.keys?.storeSetup(setup.keys, 'done', setup.deviceOnly);
      this.host.joined(false);
      resolve();
    });
  }

  cancelSetup(): Promise<void> {
    this.onboarding = null;
    this.recovering = null;
    this.pending = null;
    this.keySetup = null;
    if (this.host.keys?.discardSetup() === true) {
      this.host.discarded();
    }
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

  startNewState(): Promise<void> {
    return new Promise((resolve) => {
      this.failed();
      if (!this.locked() || !this.host.newState()) {
        throw new BackendError('invalid');
      }
      resolve();
    });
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

  /** What getAccountHistory shows. */
  history: AccountHistory = structuredClone(FAKE_HISTORY);

  getAccountHistory(): Promise<AccountHistory> {
    return new Promise((resolve) => {
      this.guard();
      resolve(structuredClone(this.history));
    });
  }

  confirmByHistory(head: string, own: AccountHistory['own']): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      if (head !== this.history.head || own !== this.history.own) {
        throw new BackendError('changed');
      }
      this.host.confirmed();
      resolve();
    });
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
