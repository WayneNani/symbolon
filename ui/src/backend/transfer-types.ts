/** Moving and copying items to another vault and to the trash, several at once (spec/04 §5.1; vaultapp/transfer.go). */
import type { BackendErrorCode } from './types';

export type StayReason = 'there' | 'read-only' | 'no-copies' | 'stopped' | 'unsupported';

/** What a move or the trash takes away. */
export interface Leaving {
  /** Selected items that stay where they are. */
  stays: { id: string; title: string; reason: StayReason }[];
  /** The vaults that the items leave, with their number. */
  sources: { vaultId: string; name: string; count: number }[];
  /** Names of the accounts that do not have the items afterwards. */
  losers: string[];
}

/** What a transfer to one vault would do. */
export interface TransferTarget extends Leaving {
  vaultId: string;
  name: string;
  /** Name of the org (ofOrg) or the other account that owns the vault; empty: the own account. */
  owner: string;
  ofOrg: boolean;
  /** Why nothing can go there; empty if something can. */
  blocked: StayReason | '';
  /** The calls of transferItems, one after the other, each with its items. */
  steps: string[][];
  /** Goes back with every step: if anybody else reads the vault by then, nothing is written ("changed"). */
  shown: string[];
  /** The accounts that read the vault besides the own one, and the number of machines. */
  readers: { id: string; name: string }[];
  machines: number;
  /** Names of those who can let themselves in, in an emergency (spec/15 BG-1). */
  emergency: string[];
  /** ISO time at which the own access ends, null for none. */
  until: string | null;
  /** The org lets nothing out of the vault. */
  noReturn: boolean;
  /** What a move breaks and the user sets up again. */
  setup: { kind: 'agent' | 'ssh-key' | 'auto-type' | 'machines'; name: string }[];
}

export interface TransferPlan {
  /** The items can only be copied, which the plan is then for. */
  readOnly: boolean;
  /** Every other vault, also those that take nothing. */
  targets: TransferTarget[];
}

export interface TransferredItem {
  id: string;
  /**
   * Where it is now: "target" (done), "source", "both", "newer" (in both, the newer one at the old place), "unknown" (at the old place
   * and probably in the target) or "gone" (not at the old place any more).
   */
  place: 'source' | 'target' | 'both' | 'newer' | 'unknown' | 'gone';
  /** The same step again brings it to its end. */
  open: boolean;
}

export interface TransferResult {
  /** Every item of the step. */
  items: TransferredItem[];
  /** What broke the step off, or empty. */
  code: BackendErrorCode | '';
  /** Trying again can help. */
  retry: boolean;
}

export interface TrashPlan extends Leaving {
  items: string[];
}

export interface TrashResult {
  kept: { id: string; title: string; code: BackendErrorCode }[];
}

export interface TransferMethods {
  /** Plans with what this device knows; asks the server nothing. */
  planTransfer(itemIds: string[], move: boolean): Promise<TransferPlan>;
  /** Runs one step of a plan. Rejects only if nothing was tried, and with "locked" when the app was locked meanwhile. */
  transferItems(itemIds: string[], vaultId: string, move: boolean, shown: string[]): Promise<TransferResult>;
  planTrash(itemIds: string[]): Promise<TrashPlan>;
  /** Moves live items to the trash (TR-1). Rejects if none could go. */
  trashItems(itemIds: string[]): Promise<TrashResult>;
}
