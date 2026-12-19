/**
 * Unlocking the desktop app with FIDO2 security keys instead of the key store's prompt (spec/07 KS-9…KS-11, KS-14).
 * Each key derives a secret with hmac-secret that unwraps the device's platform secret; the PIN goes to the key only
 * (spec/05 SK-6) and is never stored. Up to `max` keys per device (KS-9). Optional on VaultBackend: hosts without
 * security keys show nothing.
 */
export interface SecurityKeyStatus {
  /** The app can reach security keys (Linux, USB). */
  available: boolean;
  /** At least one security key unlocks this device. */
  enrolled: boolean;
  /** The keys that unlock this device, at most `max` (KS-9). */
  keys: EnrolledKey[];
  /**
   * The key store (the system prompt) still holds a copy of the platform secret (KS-11). false: only the keys open
   * this device (key store "security-key", KS-14), and the last key cannot be removed (KS-14b).
   */
  keyStoreCopy: boolean;
  /** The most keys one device can have (KS-9). */
  max: number;
  /**
   * The device was set up with keys and its account may not be at the server yet (05 §1.1 step 6): the next unlock
   * with a key completes it.
   */
  setupPending: boolean;
  /**
   * The last attempt to complete that setup was refused ("setup-refused"); AccountBackend.cancelSetup discards the
   * setup with its device record and local data.
   */
  setupRefused: boolean;
}

/** One key that unlocks this device (KS-9). */
export interface EnrolledKey {
  /** Hex hash of its credential id; only for removeSecurityKey. */
  id: string;
  /**
   * Hex AAGUID of the key model (32 characters) while unlocked; always "" while locked (it comes from the sealed copy
   * of the checks). All zeros for a key that hides its model or was enrolled before the model was kept.
   */
  aaguid: string;
  /**
   * The model name of a key whose attestation was confirmed at enrolment (05 SK-4a: a vendor root of the app's list);
   * "" for a key whose origin is not confirmed, and always "" while locked.
   */
  model: string;
  /** The key is also a passkey authority of the account (KS-13); false for now. */
  authority: boolean;
  /**
   * The key was enrolled before the checks of KS-14c: it cannot become the only way in (removeKeyStoreCopy rejects
   * "security-key-unchecked") until it is removed and added again. Known only while unlocked; false while locked.
   */
  unchecked: boolean;
}

export interface SecurityKeyBackend {
  getSecurityKey(): Promise<SecurityKeyStatus>;
  /**
   * Unlocks with any enrolled key; the user touches it (KS-10). pin is "" until the key asks for it: then the call
   * rejects "pin-required"; a wrong PIN rejects "pin-invalid"; no key, a blocked PIN or no touch "security-key"; a key
   * that holds none of this device's credentials "security-key-unknown"; another output "unlock-failed"; a device
   * record that changed while the key waited "changed" (try again); another running ceremony "security-key-busy"; a
   * missing device broker in the Flatpak "security-key-broker". While a setup is pending (setupPending) the unlock
   * creates the account at the server first: "unavailable" keeps it for the next unlock, "setup-refused" when the
   * server refused it.
   */
  unlockWithSecurityKey(pin: string): Promise<void>;
  /**
   * Adds the one connected key (unlocked only; KS-9, KS-14c): four touches, the PIN once as for
   * unlockWithSecurityKey. Rejects "security-key-enrolled" for a key that already unlocks this device,
   * "security-key-unsuitable" for a key that fails KS-14c 1 or 2, and "invalid" when `max` keys are enrolled.
   */
  enrollSecurityKey(pin: string): Promise<void>;
  /**
   * Removes one key by its id (unlocked only; KS-11). Rejects "security-key-last" for the last key of a device
   * without a key store copy (KS-14b).
   */
  removeSecurityKey(id: string): Promise<void>;
  /**
   * Deletes the key store's copy (unlocked only; KS-11, KS-14d) after one of the device's keys opened it: a key
   * ceremony like unlockWithSecurityKey (touch, pin "" until "pin-required", the same rejections). Afterwards only the
   * keys open this device, which stays "software". Rejects "invalid" without an enrolled key and
   * "security-key-unchecked" while a key enrolled before the checks of KS-14c is listed (before any touch); resolves
   * at once when the copy is gone already.
   */
  removeKeyStoreCopy(pin: string): Promise<void>;
}
