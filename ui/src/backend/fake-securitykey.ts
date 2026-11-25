import type { SecurityKeyBackend, SecurityKeyStatus } from './securitykey-types';
import { BackendError } from './types';

/** The PIN of the fake security key. */
export const FAKE_KEY_PIN = '1234';

/** In-memory SecurityKeyBackend for tests and the preview: one key with PIN FAKE_KEY_PIN. */
export class FakeSecurityKey implements SecurityKeyBackend {
  /** Test hook: the next call rejects with this code. */
  fail: 'security-key' | 'unlock-failed' | null = null;

  constructor(
    private status: SecurityKeyStatus,
    private readonly locked: () => boolean,
    private readonly unlocked: () => void,
  ) {}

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

  getSecurityKey(): Promise<SecurityKeyStatus> {
    return Promise.resolve({ ...this.status });
  }

  unlockWithSecurityKey(pin: string): Promise<void> {
    return new Promise((resolve) => {
      if (!this.status.enrolled) {
        throw new BackendError('invalid');
      }
      this.check(pin);
      this.unlocked();
      resolve();
    });
  }

  enrollSecurityKey(pin: string): Promise<void> {
    return new Promise((resolve) => {
      if (this.locked()) {
        throw new BackendError('locked');
      }
      this.check(pin);
      this.status = { ...this.status, enrolled: true };
      resolve();
    });
  }

  removeSecurityKey(): Promise<void> {
    return new Promise((resolve) => {
      if (this.locked()) {
        throw new BackendError('locked');
      }
      this.status = { ...this.status, enrolled: false };
      resolve();
    });
  }
}
