/**
 * Vaults of accounts the user did not accept (spec/05 SH-11, OI-327). They are in no list, no search, no autofill and
 * no agent; the UI shows them apart. Optional on VaultBackend: hosts without it show no such screen.
 */

import type { BackendErrorCode } from './types';

/** A vault whose owner the user did not accept. */
export interface WaitingVault {
  id: string;
  /**
   * "account": shared by an account. "org": of an org this device did not join (a claim of the server). "problem": the
   * vault could not be checked (see problem).
   */
  kind: 'account' | 'org' | 'problem';
  /** The owner's account or org id; "" for "problem". */
  ownerId: string;
  /** The contact name of the owner; "" for an account that is no contact: it did not say who it is. */
  ownerName: string;
  /** The safety number with the owner, 12 groups of 5 digits; "" for the other kinds. */
  safetyNumber: string;
  /** The role the vault gives this account; "" for the other kinds. */
  role: 'read' | 'write' | 'admin' | '';
  /** The vault was in use before the app asked for acceptance; it is until the user gives it up. */
  inUse: boolean;
  /** Its name, only for a vault in use. */
  name: string;
  problem: BackendErrorCode | null;
}

export interface WaitingVaults {
  vaults: WaitingVault[];
  /** The argument for the next page; null at the end. */
  next: string | null;
}

export interface ConsentBackend {
  /** One page of the vaults that wait, those in use first; after "" starts. Asks the server. */
  getWaitingVaults(after: string): Promise<WaitingVaults>;
  /**
   * Accepts the owner of a listed vault as a contact under name (ignored for a contact) and syncs; every vault of that
   * owner is used from then on. Rejects "invalid" when the name is empty, has a space, "/" or "@" or is taken,
   * "integrity" when the server now shows another key for the owner, "not-found" for a vault that was not listed.
   */
  acceptVaultOwner(vaultId: string, name: string): Promise<void>;
  /** Gives up a vault in use whose owner is not accepted: its items leave this device. A vault that waits stays unused. */
  declineVault(vaultId: string): Promise<void>;
}
