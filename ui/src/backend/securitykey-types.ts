/**
 * Unlocking the desktop app with a FIDO2 security key instead of the key store's prompt (spec/07 KS-9…KS-11). The
 * key derives a secret with hmac-secret that unwraps the device's platform secret; the PIN goes to the key only
 * (spec/05 SK-6) and is never stored. Optional on VaultBackend: hosts without security keys show nothing.
 */
export interface SecurityKeyStatus {
  /** The app can reach security keys (Linux, USB). */
  available: boolean;
  /** This device has a security key enrolled. */
  enrolled: boolean;
}

export interface SecurityKeyBackend {
  getSecurityKey(): Promise<SecurityKeyStatus>;
  /**
   * Unlocks with the enrolled key; the user touches it. pin is "" until the key asks for it: then the call rejects
   * "pin-required"; a wrong PIN rejects "pin-invalid"; no fitting key "security-key"; another key "unlock-failed".
   */
  unlockWithSecurityKey(pin: string): Promise<void>;
  /** Enrols the one connected key (unlocked only); the PIN as for unlockWithSecurityKey. Replaces an enrolled key. */
  enrollSecurityKey(pin: string): Promise<void>;
  /** Removes the enrolment of this device (unlocked only). */
  removeSecurityKey(): Promise<void>;
}
