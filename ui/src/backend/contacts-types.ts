/**
 * Contacts of the desktop app (spec/13 AV-7a, AV-7b, 02 PN-1, OI-8): the accounts this device pinned, the check of
 * their safety numbers and the check against what the server shows (a changed key, 02 PN-3; a fork of the contact's
 * log, 03 FR-12, OI-189). Optional on VaultBackend: hosts without it show no contacts screen.
 */

/** A pinned account. */
export interface ContactView {
  accountId: string;
  /** The contact name of the CLI's records, else the short account id. */
  name: string;
  pin: 'verified' | 'tofu' | 'seen';
  /** ISO 8601; null unless verified. */
  verified: string | null;
  /** 12 groups of 5 digits (spec/01 §11). */
  safetyNumber: string;
}

/** An entry of a log: its seq and hash (hex). */
export interface LogPosition {
  seq: number;
  hash: string;
}

/** A fork of a contact's account log (03 FR-12). */
export interface ContactFork {
  /** The first entry at which the server's log differs from the pinned branch. */
  seq: number;
  ownType: string;
  /** null when the server's log ends before it. */
  servedType: string | null;
  ownHead: LogPosition;
  servedHead: LogPosition;
  /** The resolution of the server's branch that holds against the pin; null when there is none. */
  resolution: LogPosition | null;
}

/** What the server shows for a contact, compared with the pin (spec/13 AV-7b). */
export interface ContactCheck {
  status: 'current' | 'key-changed' | 'forked' | 'uncomparable';
  /** The safety number of the key the server serves, for "key-changed" and "uncomparable"; else null. */
  servedSafetyNumber: string | null;
  /** The fork for "forked"; else null. */
  fork: ContactFork | null;
}

export interface ContactsBackend {
  listContacts(): Promise<ContactView[]>;
  /**
   * Makes the account with this name at the own server a contact. Rejects "not-found" or "invalid" when there is none
   * that the server shows to this account, "integrity" when its key changed.
   */
  addContact(handle: string): Promise<ContactView>;
  /**
   * Marks a contact verified when the number the contact read out equals the safety number (whitespace ignored).
   * Rejects "invalid" when the numbers differ (nothing changes), "not-found" for an account that is not pinned.
   */
  verifyContact(accountId: string, safetyNumber: string): Promise<void>;
  /** Compares what the server shows for a contact with the pin (fetches the contact's log). */
  checkContact(accountId: string): Promise<ContactCheck>;
  /**
   * Re-pins a contact whose key changed (or whose fork this device cannot compare) after the user compared the
   * server's safety number with the contact. Rejects "invalid" when the typed number differs from it.
   */
  acceptKeyChange(accountId: string, safetyNumber: string): Promise<void>;
  /**
   * Moves the pin of a contact to the server's branch that resolves a fork (03 FR-12): resolution is the hash
   * checkContact showed. Rejects "invalid" when the server now serves another resolution, "integrity" when the branch
   * does not resolve the fork against the pin.
   */
  acceptContactResolution(accountId: string, resolution: string): Promise<void>;
}
