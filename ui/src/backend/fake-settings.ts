import type { Settings, SettingsBackend } from './settings-types';
import { BackendError } from './types';

/** In-memory SettingsBackend for tests and the preview. */
export class FakeSettings implements SettingsBackend {
  private current: Settings = { idleLockMinutes: 5, clipboardSeconds: 30, breachCheck: false, breachAvailable: true };
  /** Test hook: the next call rejects with "unavailable". */
  fail = false;

  constructor(private readonly locked: () => boolean) {}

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
