/**
 * Account creation, recovery, head confirmation and maintenance of the desktop app (OI-75). Optional on
 * VaultBackend: hosts without it show nothing (and pair only).
 *
 * New recovery codes (spec/05 §7) take two steps: newRecoveryCodes returns the sheet of an unsigned set once; the
 * user writes the codes down or prints them and types one back with confirmRecoveryCodes, which stores the set (the
 * old codes stop working and the account keys rotate). discardRecoveryCodes drops the set; the lock drops it too.
 * The UI keeps the codes only while the dialog is open.
 */

import type { PairingCode, PairingRequest } from './types';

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

/** What the user has to recognise to confirm this device without another one (spec/05 CF-5). */
export interface AccountHistory {
  /** Names the state shown; confirmByHistory confirms exactly it. */
  head: string;
  /** The transparency log's verdict on it; "contradicted" and "unknown" (not checked) block the confirmation. */
  own: 'exact' | 'unwitnessed' | 'contradicted' | 'unknown';
  authorities: PastAuthority[];
}

/** A device, passkey or recovery code that has or had access. */
export interface PastAuthority {
  name: string;
  kind: 'device' | 'passkey' | 'recovery' | 'emergency';
  /** The recovery codes of one set, else 1. */
  count: number;
  addedAt: string | null;
  /** "" for the first one. */
  addedBy: string;
  removedAt: string | null;
  /** This device. */
  current: boolean;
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
  /** As PairingRequest.tpmPin. */
  tpmPin?: string;
}

/** A key anchored to the device of a new account (spec/05 §1.1 steps 3 and 4). */
export interface SetupKey {
  /** Identifies the key for nameSetupKey and removeSetupKey. */
  id: string;
  /** The user's name of the key; "" without one. */
  name: string;
  /** The attestation check of 05 SK-4a confirmed the key's origin (07 KS-14c 3). */
  confirmed: boolean;
  /** The model name of a confirmed key, e.g. "YubiKey 5 Series"; "" otherwise. */
  model: string;
}

/** The state of an account creation with security keys (spec/05 §1.1, 07 KS-14). */
export interface KeySetup {
  keys: SetupKey[];
  /** The most keys one device can have (07 KS-9). */
  max: number;
  /**
   * What the device will register (02 DV-2, 07 KS-14c): "hardware" when every key passed KS-14c, else "software"
   * (also before the first key).
   */
  storage: 'hardware' | 'software';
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
  /**
   * Checks a typed-back code and creates the account; afterwards the backend is unlocked. After finishKeySetup the
   * device is stored first and the account is created at the server only then: "unavailable" keeps the setup (the next
   * unlock with a key completes it), "setup-refused" means the server refused it (CancelSetup discards it); in both
   * cases the backend is locked and getSetup reports "ready".
   */
  confirmAccount(code: string): Promise<RecoveryCodesResult>;
  /**
   * Starts a new account with security keys (spec/05 §1.1 step 1): the inputs of startAccount, checked the same way;
   * nothing is written and no key is touched yet. deviceOnly is the choice "protect only this device": the keys stay
   * locks of this device and are not offered as passkeys of the account (step 7). Rejects "unavailable" when the app
   * cannot reach security keys, and as startAccount otherwise.
   */
  beginKeySetup(request: AccountRequest, deviceOnly: boolean): Promise<KeySetup>;
  /**
   * Anchors the one connected key (steps 2–4, 07 KS-14f): four touches, the PIN once ("" for a key with built-in
   * verification). Rejects as SecurityKeyBackend.enrollSecurityKey ("pin-required", "pin-invalid", "security-key",
   * "security-key-unsuitable", "security-key-enrolled" for a key that is anchored already, "security-key-busy",
   * "security-key-broker"), "invalid" when `max` keys are anchored, "not-found" without a running setup. A key whose
   * origin is not confirmed is anchored too; the UI warns (05 SK-4a).
   */
  enrollSetupKey(pin: string): Promise<KeySetup>;
  /** Names an anchored key; "" takes the name away. Rejects "invalid" for a name that is too long. */
  nameSetupKey(id: string, name: string): Promise<KeySetup>;
  /** Drops an anchored key again before the account exists ("not-found" for an unknown id). */
  removeSetupKey(id: string): Promise<KeySetup>;
  /**
   * Creates the account locally and returns its recovery sheet once, as startAccount; confirmAccount follows. Rejects
   * "invalid" without a key.
   */
  finishKeySetup(): Promise<RecoverySheet>;
  /**
   * Starts pairing this installation as a device protected by security keys (spec/05 §1.1 last paragraph, §3; OI-282):
   * the inputs of VaultBackend.startPairing, checked the same way, with the RP ID; nothing is written and no key is
   * touched yet. deviceOnly as for beginKeySetup. enrollSetupKey and removeSetupKey follow, then startKeyPairing;
   * cancelSetup drops it before that. Rejects "unavailable" when the app cannot reach security keys.
   */
  beginKeyPairing(request: PairingRequest, deviceOnly: boolean): Promise<KeySetup>;
  /**
   * Starts the rendezvous of a pairing with keys and returns the code to type on another device; then
   * VaultBackend.awaitPairing and cancelPairing as after startPairing. Rejects "invalid" without an anchored key,
   * "not-found" without a running pairing with keys.
   */
  startKeyPairing(): Promise<PairingCode>;
  /**
   * Fetches the account's recovery material and returns its fingerprint ("not-found" for an unknown account). Works
   * without a key store when the app reaches security keys (recoverWithKeys follows).
   */
  startRecovery(request: RecoveryRequest): Promise<RecoveryCheck>;
  /**
   * Protects the device of the running recovery (after startRecovery) with security keys instead of the key store
   * (spec/05 §1.1 last paragraph, §4): enrollSetupKey and removeSetupKey follow, then finishRecovery, which then
   * rejects "invalid" without an anchored key. deviceOnly as for beginKeySetup. Rejects "unavailable" when the app
   * cannot reach security keys, "not-found" without a running recovery.
   */
  recoverWithKeys(deviceOnly: boolean): Promise<KeySetup>;
  /**
   * Joins with a recovery code; afterwards the backend is unlocked and the device unconfirmed. Rejects "invalid" for a
   * code that does not fit (the recovery stays for another code), "unavailable" without recoverWithKeys and without a
   * key store.
   */
  finishRecovery(code: string, tpmPin?: string): Promise<void>;
  /**
   * Starts a sign-in with a security key on this installation (spec/05 SK-7, OI-282): the inputs of startRecovery,
   * checked the same way, with the account's RP ID; nothing is written and no key is touched yet. deviceOnly as for
   * beginKeySetup. enrollSetupKey and removeSetupKey follow, then finishKeySignIn; cancelSetup drops it. Rejects
   * "unavailable" when the app cannot reach security keys.
   */
  beginKeySignIn(request: RecoveryRequest, deviceOnly: boolean): Promise<KeySetup>;
  /**
   * Signs in with the one connected key that is a passkey of the account (one touch, the PIN once; "" for a key with
   * built-in verification) and joins as an unconfirmed device; afterwards the backend is unlocked. Rejects
   * "security-key-unknown" when no connected key is a passkey of the account (or the account has no passkey with PRF),
   * the PIN and key codes of a ceremony, "unavailable" for an unreachable server: the anchored keys stay for another
   * try. "integrity" (the server lied, LC-2) and a failed join drop them: the sign-in begins anew ("not-found"
   * afterwards). "invalid" without an anchored key, "not-found" without a running sign-in.
   */
  finishKeySignIn(pin: string): Promise<void>;
  /**
   * Drops an account creation, a recovery, a sign-in with a key or a pairing with keys before startKeyPairing, and a
   * stored setup with keys that the server refused (with its device record and local data; securityKey.getSecurityKey
   * reports setupRefused).
   */
  cancelSetup(): Promise<void>;
  /**
   * Gives up the missing client state of this device after "state-missing" and the user's yes: the next unlock takes
   * over what the server serves now, and the device has to be confirmed again. Rejects "invalid" while unlocked or when
   * the state is there.
   */
  startNewState(): Promise<void>;
  /** Starts the head confirmation of this unconfirmed device and returns the code for a confirmed device. */
  startConfirmation(): Promise<{ code: string }>;
  /**
   * Waits for the confirmed device; then this device is confirmed and its recovery completed. Rejects "cancelled"
   * after cancelConfirmation or a timeout, "not-found" when the server discarded the code, "locked" on the lock.
   */
  awaitConfirmation(): Promise<void>;
  cancelConfirmation(): Promise<void>;
  /** Everything that ever had access to the account; "invalid" on a confirmed device. */
  getAccountHistory(): Promise<AccountHistory>;
  /**
   * Confirms this device without another one after the user recognised the history with this head and verdict, and
   * completes its recovery; "changed" when it is another one now, "integrity" when the transparency log contradicts it.
   */
  confirmByHistory(head: string, own: AccountHistory['own']): Promise<void>;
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
  /**
   * The time from which this device may delete the account when it was added less than 7 days ago (spec/05 AD-1);
   * nothing was deleted. Else null.
   */
  allowedFrom: string | null;
  /** False when the account is deleted but the local data could not be removed completely. */
  localRemoved: boolean;
}
