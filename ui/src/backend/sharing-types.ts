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

/** Somebody who gets into the vault by themselves after asking and waiting, unless an admin objects (spec/15 BG-1). */
export interface Responder extends VaultPerson {
  role: VaultRole;
  /** Seconds from the request to the access. */
  wait: number;
  /** Seconds the access lasts. */
  duration: number;
}

/** The open request of an access alert; hash names exactly the one that was shown. */
export interface AccessRequest {
  vaultId: string;
  requestId: string;
  hash: string;
  accountId: string;
  role: VaultRole;
  /** The end that was asked for, or that an emergency gives; null for none. */
  until: string | null;
  /** An emergency request that no setup in force fits: nobody gets in by it. */
  unmatched: boolean;
}

/** An open request of the own account, as the server states it. */
export interface OwnAccessRequest {
  vaultId: string;
  emergency: boolean;
  role: VaultRole;
  until: string | null;
  reason: string;
  at: string | null;
}

/** What the release of a waiting vault accepts (spec/03 AN-4). */
export interface VaultRelease {
  /** Who made the changes. */
  accounts: string[];
  /** Changes to who holds the vault. */
  entries: { seq: number; type: string; account: string }[];
  /** Changes to its items; `new` of them this device sees for the first time. */
  changes: WaitingChange[];
  new: number;
  /** The own account may release it. */
  allowed: boolean;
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
  /** An org owns the vault: its members can ask for access, and some may get in in an emergency. */
  ofOrg: boolean;
  responders: Responder[];
}

/** A change of items by an account. */
export interface WaitingChange {
  seq: number;
  account: string;
}

/** What a removal accepts beside it (spec/05 RV-9). */
export interface RemovalPreview {
  /** Changes of the removed accounts that wait for a confirmation only they could give. */
  changes: WaitingChange[];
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
  /** Grants the vault until an ISO time, "" for no end (an admin has none). Rejects "changed" when the account holds it already. */
  share(vaultId: string, accountId: string, role: VaultRole, until: string): Promise<void>;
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
  /** Names somebody of the org who gets in by themselves in an emergency; wait and duration in seconds. */
  setUpEmergencyAccess(vaultId: string, accountId: string, role: VaultRole, wait: number, duration: number): Promise<void>;
  /** Ends that, for an open request too, and takes back an access it gave. */
  endEmergencyAccess(vaultId: string, accountId: string): Promise<ExposedItem[]>;
  /** Asks the admins of a vault of an org for access; emergency: as somebody they named for that. */
  requestAccess(vaultId: string, role: VaultRole, until: string, reason: string, emergency: boolean): Promise<void>;
  getOwnRequests(): Promise<OwnAccessRequest[]>;
  /** Answers a request with a grant. Rejects "changed" when it is not the request that was shown, or was answered. */
  grantRequest(vaultId: string, requestId: string, hash: string, role: VaultRole, until: string): Promise<void>;
  denyRequest(vaultId: string, requestId: string): Promise<void>;
  /** What the release of the vault of a "vault-waits" alert accepts. */
  getVaultRelease(alertId: string): Promise<VaultRelease>;
  /** Releases what getVaultRelease showed; rejects "changed" when something came after that. */
  releaseVault(alertId: string): Promise<void>;
}
