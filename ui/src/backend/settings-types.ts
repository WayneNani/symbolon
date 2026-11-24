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

export interface SettingsBackend {
  getSettings(): Promise<Settings>;
  /** Rejects "invalid" for values out of bounds. Takes effect at once (idle timer, next copy). */
  setSettings(settings: Settings): Promise<void>;
}

export const IDLE_MINUTES = [1, 2, 5, 10, 15, 30, 60] as const;
export const CLIPBOARD_SECONDS = [10, 20, 30, 60, 90, 120] as const;
