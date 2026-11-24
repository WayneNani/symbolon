/** Device-local settings of the desktop app (OI-75). Optional on VaultBackend: hosts without them show no screen. */
export interface Settings {
  /** Lock after this many minutes without use (1 … 60). */
  idleLockMinutes: number;
  /** Clear a copied value after this many seconds (10 … 120). */
  clipboardSeconds: number;
  /** The breach check of the security report (Have I Been Pwned, k-anonymity; spec/10 §5). */
  breachCheck: boolean;
  /** False when the app has no client for the breach check; the switch is then read-only. Ignored by setSettings. */
  breachAvailable: boolean;
}

/** What removing a device does (05 §6): the account rotates and every vault and org log is re-anchored. */
export interface RemovalPlan {
  deviceId: string;
  name: string;
  /** "device", "passkey" or "recovery". */
  kind: string;
  /** "rotate": the vault gets a new key; "anchor": the account only writes or reads it. */
  vaults: { name: string; action: 'rotate' | 'anchor' }[];
  orgs: number;
  /** Items the removed device could read: if it was lost, their secrets should be changed. */
  items: number;
}

export interface SettingsBackend {
  getSettings(): Promise<Settings>;
  /** Rejects "invalid" for values out of bounds. Takes effect at once (idle timer, next copy). */
  setSettings(settings: Settings): Promise<void>;
  /** The plan of removing a device of the security report's list; "invalid" for this device. */
  getRemovalPlan(deviceId: string): Promise<RemovalPlan>;
  /**
   * Removes the device and rotates the account (after the UI's confirmation). Rejects "unavailable" and locks the app
   * when the upload broke off (the next unlock completes it).
   */
  removeDevice(deviceId: string): Promise<void>;
}

export const IDLE_MINUTES = [1, 2, 5, 10, 15, 30, 60] as const;
export const CLIPBOARD_SECONDS = [10, 20, 30, 60, 90, 120] as const;
