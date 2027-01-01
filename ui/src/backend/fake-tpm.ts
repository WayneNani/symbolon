import { BackendError, type TPMBackend, type TPMStatus } from './types';

/** The PIN of the fake's device when its key store is the TPM from the start. */
export const FAKE_TPM_PIN = 'rotes-fahrrad';

/** In-memory TPM for tests and the preview (spec/07 KS-25). */
export class FakeTPM implements TPMBackend {
  private pin = FAKE_TPM_PIN;

  constructor(
    /** What getTPM answers; a test may change it. */
    readonly status: TPMStatus,
    private readonly unlocked: () => void,
  ) {}

  /** Keeps the key of a new device under `pin`. */
  protect(pin: string): void {
    if (pin.length < this.status.minPin) {
      throw new BackendError('tpm-pin-short');
    }
    this.pin = pin;
  }

  getTPM(): Promise<TPMStatus> {
    return Promise.resolve({ ...this.status });
  }

  unlockWithPIN(pin: string): Promise<void> {
    if (this.status.attemptsLeft === 0) {
      return Promise.reject(new BackendError('tpm-locked'));
    }
    if (pin !== this.pin) {
      this.status.attemptsLeft--;
      return Promise.reject(new BackendError('tpm-pin'));
    }
    this.unlocked();
    return Promise.resolve();
  }
}
