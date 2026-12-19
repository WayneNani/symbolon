import type { EnrolledKey, SecurityKeyBackend, SecurityKeyStatus } from './securitykey-types';
import { BackendError } from './types';

/** The PIN of every fake security key. */
export const FAKE_KEY_PIN = '1234';

/** The most keys of one device (spec/07 KS-9). */
export const FAKE_MAX_KEYS = 4;

/** The AAGUIDs the fake keys report in turn: a known model, then one that hides it (all zeros). */
const FAKE_AAGUIDS = ['cb69481e8ff7403993ec0a2729a154a8', '00000000000000000000000000000000'];
/** The confirmed models of the fake keys (05 SK-4a): the first AAGUID passes the attestation check. */
const FAKE_MODELS: Record<string, string> = { cb69481e8ff7403993ec0a2729a154a8: 'YubiKey 5 Series' };

/** The codes the test hook `fail` can inject into the next ceremony. */
export type FakeKeyFailure =
  | 'security-key'
  | 'security-key-unknown'
  | 'unlock-failed'
  | 'changed'
  | 'security-key-unsuitable'
  | 'security-key-enrolled'
  | 'security-key-busy'
  | 'security-key-broker';

/** The state a FakeSecurityKey starts with. */
export interface FakeSecurityKeyState {
  /** Keys enrolled at the start. */
  keys: number;
  /** The key store still holds its copy (spec/07 KS-11). */
  keyStoreCopy: boolean;
  /** How many of the first keys were enrolled before the checks of KS-14c. Default none. */
  unchecked?: number;
}

/**
 * In-memory SecurityKeyBackend for tests and the preview: up to FAKE_MAX_KEYS keys, each with PIN FAKE_KEY_PIN. Every
 * enrolment adds the "connected" key as a new one.
 */
export class FakeSecurityKey implements SecurityKeyBackend {
  /** Test hook: the next unlock or enrolment rejects with this code. */
  fail: FakeKeyFailure | null = null;

  private keys: { id: string; aaguid: string; unchecked: boolean }[] = [];
  private keyStoreCopy: boolean;
  private serial = 0;

  constructor(
    initial: FakeSecurityKeyState,
    private readonly locked: () => boolean,
    private readonly unlocked: () => void,
  ) {
    this.keyStoreCopy = initial.keyStoreCopy;
    for (let i = 0; i < initial.keys; i++) {
      this.add(i < (initial.unchecked ?? 0));
    }
  }

  private add(unchecked = false): void {
    const aaguid = FAKE_AAGUIDS[this.serial % FAKE_AAGUIDS.length] ?? '';
    this.serial++;
    this.keys.push({ id: `fake-key-${String(this.serial)}`, aaguid, unchecked });
  }

  private check(pin: string): void {
    if (this.fail !== null) {
      const code = this.fail;
      this.fail = null;
      throw new BackendError(code);
    }
    if (pin === '') {
      throw new BackendError('pin-required');
    }
    if (pin !== FAKE_KEY_PIN) {
      throw new BackendError('pin-invalid');
    }
  }

  private unlockedOnly(): void {
    if (this.locked()) {
      throw new BackendError('locked');
    }
  }

  getSecurityKey(): Promise<SecurityKeyStatus> {
    // The AAGUIDs and the checks are sealed: the Go side reports them only while unlocked.
    const hidden = this.locked();
    const keys: EnrolledKey[] = this.keys.map((k) => ({
      id: k.id,
      aaguid: hidden ? '' : k.aaguid,
      model: hidden ? '' : (FAKE_MODELS[k.aaguid] ?? ''),
      authority: false,
      unchecked: !hidden && k.unchecked,
    }));
    return Promise.resolve({
      available: true,
      enrolled: keys.length > 0,
      keys,
      keyStoreCopy: this.keyStoreCopy,
      max: FAKE_MAX_KEYS,
    });
  }

  unlockWithSecurityKey(pin: string): Promise<void> {
    return new Promise((resolve) => {
      if (this.keys.length === 0) {
        throw new BackendError('invalid');
      }
      this.check(pin);
      this.unlocked();
      resolve();
    });
  }

  enrollSecurityKey(pin: string): Promise<void> {
    return new Promise((resolve) => {
      this.unlockedOnly();
      if (this.keys.length >= FAKE_MAX_KEYS) {
        throw new BackendError('invalid');
      }
      this.check(pin);
      this.add();
      resolve();
    });
  }

  removeSecurityKey(id: string): Promise<void> {
    return new Promise((resolve) => {
      this.unlockedOnly();
      const index = this.keys.findIndex((k) => k.id === id);
      if (index < 0) {
        throw new BackendError('not-found');
      }
      if (this.keys.length === 1 && !this.keyStoreCopy) {
        throw new BackendError('security-key-last');
      }
      this.keys.splice(index, 1);
      resolve();
    });
  }

  /** A key ceremony as unlockWithSecurityKey after the checks of the Go side (KS-11, KS-14d). */
  removeKeyStoreCopy(pin: string): Promise<void> {
    return new Promise((resolve) => {
      this.unlockedOnly();
      if (!this.keyStoreCopy) {
        resolve();
        return;
      }
      if (this.keys.length === 0) {
        throw new BackendError('invalid');
      }
      if (this.keys.some((k) => k.unchecked)) {
        throw new BackendError('security-key-unchecked');
      }
      this.check(pin);
      this.keyStoreCopy = false;
      resolve();
    });
  }
}
