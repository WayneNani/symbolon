/**
 * Account creation, recovery, head confirmation and maintenance of the desktop app (OI-75). Optional on
 * VaultBackend: hosts without it show nothing (and pair only).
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

/** A new account (spec/05 §1). */
export interface AccountRequest {
  server: string;
  handle: string;
  deviceName: string;
  /** The account's passkey RP ID, fixed for its lifetime; "" is symbolon.space. */
  rpId: string;
  /** The single-use invite token of the server operator. */
  invite: string;
}

/** The account a recovery joins (spec/05 §4). */
export interface RecoveryRequest {
  server: string;
  handle: string;
  deviceName: string;
  /** The RP ID on the recovery sheet; "" is symbolon.space. */
  rpId: string;
}

export interface RecoveryCheck {
  /** The account fingerprint the user compares with the recovery sheet. */
  fingerprint: string;
}

/** The device that asks a confirmed device for its head confirmation (spec/05 §3.1). Names are display data. */
export interface ConfirmRequestView {
  deviceId: string;
  deviceName: string;
  addedById: string;
  addedByName: string;
  addedByKind: 'device' | 'passkey' | 'recovery';
}

export interface AccountBackend {
  /**
   * Prepares a new account and returns its recovery sheet once; nothing exists until confirmAccount. Rejects
   * "invalid" for unusable inputs or when the installation has a device, "rp-mismatch" when the server uses another
   * RP ID, "unavailable" without a key store.
   */
  startAccount(request: AccountRequest): Promise<RecoverySheet>;
  /** Checks a typed-back code and creates the account; afterwards the backend is unlocked. */
  confirmAccount(code: string): Promise<RecoveryCodesResult>;
  /** Fetches the account's recovery material and returns its fingerprint ("not-found" for an unknown account). */
  startRecovery(request: RecoveryRequest): Promise<RecoveryCheck>;
  /**
   * Joins with a recovery code; afterwards the backend is unlocked and the device unconfirmed. Rejects "invalid" for a
   * code that does not fit (the recovery stays for another code).
   */
  finishRecovery(code: string): Promise<void>;
  /** Drops an account creation or a recovery. */
  cancelSetup(): Promise<void>;
  /** Starts the head confirmation of this unconfirmed device and returns the code for a confirmed device. */
  startConfirmation(): Promise<{ code: string }>;
  /**
   * Waits for the confirmed device; then this device is confirmed and its recovery completed. Rejects "cancelled"
   * after cancelConfirmation or a timeout, "not-found" when the server discarded the code, "locked" on the lock.
   */
  awaitConfirmation(): Promise<void>;
  cancelConfirmation(): Promise<void>;
  /** On a confirmed device: which device asks for the code typed here (nothing is answered yet). */
  getConfirmationRequest(code: string): Promise<ConfirmRequestView>;
  /** Confirms the device the request named; "integrity" when the request changed. */
  approveConfirmation(code: string, deviceId: string): Promise<void>;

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

  /** The account this device belongs to. */
  getAccount(): Promise<AccountInfo>;
  /**
   * Deletes the account at the server (spec/05 §15.1) after the user typed its handle. Rejects "invalid" when the
   * handle does not match or the device may not write. With blockers nothing is deleted; once deleted, the backend
   * is locked and set up anew (getSetup reports "new").
   */
  deleteAccount(handle: string): Promise<DeletionResult>;
}

export interface AccountInfo {
  handle: string;
  server: string;
  /** The name of this device. */
  device: string;
}

/** A vault or org to hand over before the account can be deleted (AD-4). */
export interface DeletionBlocker {
  kind: 'vault' | 'org';
  name: string;
  /** Other members. */
  members: number;
}

export interface DeletionResult {
  deleted: boolean;
  blockers: DeletionBlocker[];
  /** False when the account is deleted but the local data could not be removed completely. */
  localRemoved: boolean;
}
