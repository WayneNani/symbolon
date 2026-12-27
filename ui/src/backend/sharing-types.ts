/**
 * Vaults and sharing (spec/05 §8, §9): creating a vault, who holds it, granting and revoking, and the server's access
 * records. Optional on VaultBackend: hosts without it show no "Neuer Tresor" and no "Zugriff".
 */
import type { ItemType } from './types';

export type VaultRole = 'read' | 'write' | 'admin';

/** Another account. */
export interface VaultPerson {
  accountId: string;
  name: string;
  pin: 'verified' | 'tofu' | 'seen';
}

/** Another account that holds the vault. */
export interface VaultMember extends VaultPerson {
  role: VaultRole;
  /** ISO time at which a temporary grant ends; null for a permanent one. */
  until: string | null;
}

/** A group of an org. */
export interface VaultGroup {
  orgId: string;
  groupId: string;
  name: string;
  /** Name of the org. */
  org: string;
  /** Its members without the own account. */
  people: VaultPerson[];
  /** The account ids of the members that hold the vault. */
  holding: string[];
}

export interface VaultAccess {
  name: string;
  /** Name of the org or the other account that owns the vault; empty: the own account. */
  owner: string;
  /** The own account may change who holds the vault. */
  manage: boolean;
  role: VaultRole;
  members: VaultMember[];
  /** Machines that read the vault; while there are any, no account can be added (spec/05 MA-6). */
  machines: number;
  /** Who can be added. */
  candidates: VaultPerson[];
  groups: VaultGroup[];
}

/** What a removal accepts beside it (spec/05 RV-9). */
export interface RemovalPreview {
  /** Changes of the removed accounts that wait for a confirmation only they could give. */
  changes: { seq: number; account: string }[];
  /** Whether there are any could not be determined. */
  unknown: boolean;
}

/** An item a removed account could read. */
export interface ExposedItem {
  title: string;
  type: ItemType | '';
  /** The key of an SSH key item, which only a new key makes useless (spec/09 SA-17); empty for others and an unreadable key. */
  keyType: string;
  fingerprint: string;
  /** The authorized_keys line to remove. */
  line: string;
}

/** An access record of the server; nobody can check it. */
export interface VaultRead {
  at: string;
  who: string;
  /** who is the short id of a machine. */
  machine: boolean;
  kind: 'item' | 'vault-envelope' | 'machine-envelope' | 'attachment-chunk' | 'unknown';
  /** Title or short id of the item. */
  title: string;
}

export interface SharingBackend {
  /**
   * Creates a vault for items ("shared") or programs ("secrets") and returns its id; orgId is empty for an own vault.
   * Rejects "name-taken" for a name that is taken or not allowed.
   */
  createVault(name: string, kind: 'shared' | 'secrets', orgId: string): Promise<string>;
  getAccess(vaultId: string): Promise<VaultAccess>;
  /** Rejects "changed" when the account holds the vault already. */
  share(vaultId: string, accountId: string, role: VaultRole): Promise<void>;
  /**
   * Grants the vault to the members of a group who do not hold it yet. accountIds are the members the user saw; rejects
   * "changed" when the group has another one by now.
   */
  shareWithGroup(vaultId: string, orgId: string, groupId: string, accountIds: string[], role: VaultRole): Promise<void>;
  previewRemoval(vaultId: string, accountIds: string[]): Promise<RemovalPreview>;
  /** Removes accounts, changes the vault's key and returns the items they could read. */
  remove(vaultId: string, accountIds: string[]): Promise<ExposedItem[]>;
  /** The newest access records, newest first; only for admins of the vault. */
  getReads(vaultId: string): Promise<VaultRead[]>;
}
