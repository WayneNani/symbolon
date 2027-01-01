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
  /** No notifications of the desktop (spec/17 §10). */
  quiet: boolean;
}

/** What removing a device does (05 §6): the account rotates and every vault and org log is re-anchored. */
export interface RemovalPlan {
  deviceId: string;
  name: string;
  /** As in DeviceView: a name given later can come from any own device, also from the one to remove. */
  registered: string;
  /** "device", "passkey" or "recovery". */
  kind: string;
  /** "rotate": the vault gets a new key; "anchor": the account only writes or reads it. */
  vaults: { name: string; action: 'rotate' | 'anchor' }[];
  orgs: number;
  /** Items the removed device could read: if it was lost, their secrets should be changed. */
  items: number;
}

/** The request of a new device as this device verified it (05 PR-1). The name is display data. */
export interface PairingRequestView {
  authorityId: string;
  name: string;
  /** "hardware" or "software", as the new device states it. */
  storage: string;
}

export interface SettingsBackend {
  getSettings(): Promise<Settings>;
  /** Rejects "invalid" for values out of bounds. Takes effect at once (idle timer, next copy). */
  setSettings(settings: Settings): Promise<void>;
  /**
   * Names a device or security key of the account for all own devices (spec/05 SH-8a). Rejects "invalid" for a name that is
   * empty or too long.
   */
  renameDevice(deviceId: string, name: string): Promise<void>;
  /** The plan of removing a device of the security report's list; "invalid" for this device. */
  getRemovalPlan(deviceId: string): Promise<RemovalPlan>;
  /**
   * Removes the device and rotates the account (after the UI's confirmation). Rejects "unavailable" and locks the app
   * when the upload broke off (the next unlock completes it).
   */
  removeDevice(deviceId: string): Promise<void>;
  /** Opens the pairing window for 10 minutes: only then does the server accept a new device's request (05 PR-11). */
  expectPairing(): Promise<void>;
  /**
   * Fetches and verifies the request of the code a new device shows and keeps it until approvePairing, declinePairing
   * or the lock (05 PR-10). A code works once on this device. Rejects "invalid" for a wrong or used code, "not-found"
   * when no device waits under it.
   */
  receivePairing(code: string): Promise<PairingRequestView>;
  /** Adds the device of the kept request; "integrity" when it is not the one shown. */
  approvePairing(authorityId: string): Promise<void>;
  declinePairing(): Promise<void>;
}

export const IDLE_MINUTES = [1, 2, 5, 10, 15, 30, 60] as const;
export const CLIPBOARD_SECONDS = [10, 20, 30, 60, 90, 120] as const;
