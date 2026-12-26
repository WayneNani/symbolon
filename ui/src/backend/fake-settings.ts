import type { PairingRequestView, RemovalPlan, Settings, SettingsBackend } from './settings-types';
import type { DeviceView } from './types';
import { BackendError } from './types';

/** The code a new device shows, as the fake accepts it, and the request it names. */
export const FAKE_PAIRING_CODE = 'M4TX-9KQA-2WPD-7HCB-VN3E-R6';
export const FAKE_PAIRING_REQUEST: PairingRequestView = { authorityId: 'a-phone', name: 'Handy', storage: 'hardware' };

/** In-memory SettingsBackend for tests and the preview. */
export class FakeSettings implements SettingsBackend {
  private current: Settings = { idleLockMinutes: 5, clipboardSeconds: 30, breachCheck: false, breachAvailable: true };
  /** Test hook: the next call rejects with "unavailable". */
  fail = false;

  constructor(
    private readonly locked: () => boolean,
    private readonly devices: () => DeviceView[],
    private readonly remove: (deviceId: string) => void,
    private readonly add: (name: string) => void,
  ) {}

  private device(deviceId: string): DeviceView {
    const d = this.devices().find((x) => x.id === deviceId);
    if (d === undefined) {
      throw new BackendError('not-found');
    }
    if (d.current) {
      throw new BackendError('invalid');
    }
    return d;
  }

  getRemovalPlan(deviceId: string): Promise<RemovalPlan> {
    return new Promise((resolve) => {
      this.guard();
      const d = this.device(deviceId);
      resolve({
        deviceId,
        name: d.name,
        kind: 'device',
        vaults: [
          { name: 'Persönlich', action: 'rotate' },
          { name: 'Familie', action: 'anchor' },
        ],
        orgs: 1,
        items: 12,
      });
    });
  }

  removeDevice(deviceId: string): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      this.device(deviceId);
      this.remove(deviceId);
      resolve();
    });
  }

  private window = false;
  /** The kept request (test hook: null after an answer). */
  pairing: PairingRequestView | null = null;

  expectPairing(): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      this.window = true;
      resolve();
    });
  }

  receivePairing(code: string): Promise<PairingRequestView> {
    return new Promise((resolve) => {
      this.guard();
      this.pairing = null;
      if (!this.window || code.trim() !== FAKE_PAIRING_CODE) {
        throw new BackendError('not-found');
      }
      this.pairing = { ...FAKE_PAIRING_REQUEST };
      resolve(this.pairing);
    });
  }

  approvePairing(authorityId: string): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      const r = this.pairing;
      this.pairing = null;
      if (r?.authorityId !== authorityId) {
        throw new BackendError(r === null ? 'not-found' : 'integrity');
      }
      this.window = false;
      this.add(r.name);
      resolve();
    });
  }

  declinePairing(): Promise<void> {
    this.pairing = null;
    return Promise.resolve();
  }

  /** Test hook: whether the app has a breach-check client. */
  setBreachAvailable(available: boolean): void {
    this.current = { ...this.current, breachAvailable: available };
  }

  private guard(): void {
    if (this.locked()) {
      throw new BackendError('locked');
    }
    if (this.fail) {
      this.fail = false;
      throw new BackendError('unavailable');
    }
  }

  getSettings(): Promise<Settings> {
    return new Promise((resolve) => {
      this.guard();
      resolve({ ...this.current });
    });
  }

  setSettings(settings: Settings): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      if (settings.idleLockMinutes < 1 || settings.idleLockMinutes > 60) {
        throw new BackendError('invalid');
      }
      this.current = { ...settings, breachAvailable: this.current.breachAvailable };
      resolve();
    });
  }
}
