/**
 * Account maintenance of the desktop app (OI-75). Optional on VaultBackend: hosts without it show nothing.
 *
 * New recovery codes (spec/05 §7) take two steps: newRecoveryCodes returns the sheet of an unsigned set once; the
 * user writes the codes down or prints them and types one back with confirmRecoveryCodes, which stores the set (the
 * old codes stop working and the account keys rotate). discardRecoveryCodes drops the set; the lock drops it too.
 * The UI keeps the codes only while the dialog is open.
 */

/** The recovery sheet (RC-K2): what a device that recovers with a code needs. */
export interface RecoverySheet {
  /** Eight codes, 28 characters in groups of four. */
  codes: string[];
  server: string;
  handle: string;
  /** The account fingerprint the recovering device compares (05 §4). */
  fingerprint: string;
  /** The account's passkey RP ID (02 RI-2). */
  rpId: string;
  /** Active codes the set replaces. */
  replaces: number;
}

export interface RecoveryCodesResult {
  /** The typed code was one of the set and the set is stored. */
  stored: boolean;
  /** Further codes the set takes; 0 with stored false: the set was dropped, nothing was stored. */
  attemptsLeft: number;
  /** Old codes the set replaced. */
  removed: number;
}

export interface AccountBackend {
  /**
   * Creates an unsigned set and returns its sheet. Rejects "invalid" on an unconfirmed device, during a recovery or
   * a pending rotation, "quota" past the limit of secrets.
   */
  newRecoveryCodes(): Promise<RecoverySheet>;
  /**
   * Checks a typed-back code and stores the set. Rejects "not-found" without a set; "unavailable" when the upload
   * broke off (the app locks; the next unlock completes it).
   */
  confirmRecoveryCodes(code: string): Promise<RecoveryCodesResult>;
  /** Drops the unsigned set. */
  discardRecoveryCodes(): Promise<void>;
}
