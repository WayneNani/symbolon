/**
 * Contacts of the desktop app (spec/13 AV-7a, 02 PN-1, OI-8): the accounts this device pinned and the check of their
 * safety numbers. Optional on VaultBackend: hosts without it show no contacts screen.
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

export interface ContactsBackend {
  listContacts(): Promise<ContactView[]>;
  /**
   * Marks a contact verified when the number the contact read out equals the safety number (whitespace ignored).
   * Rejects "invalid" when the numbers differ (nothing changes), "not-found" for an account that is not pinned.
   */
  verifyContact(accountId: string, safetyNumber: string): Promise<void>;
}
