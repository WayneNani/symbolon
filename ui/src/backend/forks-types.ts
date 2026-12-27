/** What the user does when the server shows something else than this device knows (spec/03 FR-4…FR-8, spec/28 W-B). Optional on VaultBackend. */
import type { WaitingChange } from './sharing-types';
import type { AccountChange, ApprovalResult, BackendErrorCode } from './types';

/** A change of the account log with the names of who signed it. */
export interface ForkChange extends AccountChange {
  signers: string;
  at: string | null;
}

/** A device or another authority of the account. */
export interface ForkSigner {
  id: string;
  name: string;
  /** "device", "passkey", "recovery" or "emergency". */
  kind: string;
}

/** The two versions of the account log from where they part. */
export interface AccountForkView {
  /** When the last common change was made. */
  since: string | null;
  /** The changes of this device's version, which go if it follows the server's. */
  own: ForkChange[];
  served: ForkChange[];
  /** Another device resolved it with a recovery code: acceptAccountFork. */
  resolved: boolean;
  /** This device may resolve it: resolveAccountFork. */
  resolvable: boolean;
  /** They signed changes of this device's version and count in the server's; the resolution can remove them. */
  signers: ForkSigner[];
}

/** An entry of the log of a vault or an org; subject is whose access it changes, "" for other entries. */
export interface LogChange {
  seq: number;
  type: string;
  subject: string;
  signers: string;
  at: string | null;
}

/**
 * A difference in rights. "role": detail is the role that is left, "" for none or, in `lost`, a reduced one; "emergency": its
 * access in an emergency ended; "only-own": has access only in this device's version; "group" and "manager": name is no member or
 * no manager of the group detail any more, in `carried` the names of all who still are; "threshold": detail approvals; "policy":
 * detail is a setting, in `carried` name is its value; "underquorum": detail is the type of an entry that name signed.
 */
export interface ForkFact {
  kind: 'role' | 'emergency' | 'only-own' | 'group' | 'manager' | 'threshold' | 'policy' | 'underquorum';
  name: string;
  detail: string;
}

/** What a choice between two versions of a vault or an org depends on. */
export interface LogForkView {
  kind: 'vault' | 'org';
  name: string;
  /** The last entry of both versions, to compare with other members. */
  ownHead: string;
  servedHead: string;
  /** The changes that only this device's version has. */
  own: LogChange[];
  /** The server's first other change, null if it ends before. */
  served: LogChange | null;
  /** What this device's version restricted or gave, and what a resolution by this device takes over. */
  lost: ForkFact[];
  carried: ForkFact[];
  /** Changes of items that count again with the server's version. */
  readmitted: WaitingChange[];
  /** Entries and changes of items signed with a replaced key of the own account: a removed device may have forged them. */
  forged: LogChange[];
  suspect: WaitingChange[];
  /** The item changes of the server do not validate: readmitted and suspect may lack some. */
  incomplete: boolean;
  /** An admin resolved it: acceptLogFork. resolvedBy names who. */
  resolved: boolean;
  resolvedBy: string;
  /** This device may resolve it: resolveLogFork. With a threshold above 1 that only proposes it and takes over nothing. */
  resolvable: boolean;
  threshold: number;
}

export interface ReuploadResult {
  uploaded: number;
  /** The logs that the server did not take. */
  failed: { kind: 'account' | 'vault' | 'org'; name: string; code: BackendErrorCode }[];
  /** The error of the sync after it, null if this device syncs again. */
  problem: BackendErrorCode | null;
}

/** Every operation accepts only what the matching get call showed last: "changed" if the server shows something else by now. */
export interface ForksBackend {
  /** Rejects "not-found" if the versions do not part any more, "no-copy" if this device cannot compare them. */
  getAccountFork(): Promise<AccountForkView>;
  acceptAccountFork(): Promise<void>;
  /** Removes the signers with these ids and changes every key of the account. Rejects "invalid" for a wrong recovery code. */
  resolveAccountFork(code: string, remove: string[]): Promise<void>;
  /** Uploads what the server lost with an older backup (28 RU-1), and syncs. Changes of items cannot be uploaded again (RU-6). */
  reupload(): Promise<ReuploadResult>;
  /** For an alert "log-fork"; rejects like getAccountFork. */
  getLogFork(alertId: string): Promise<LogForkView>;
  acceptLogFork(alertId: string): Promise<void>;
  /** An org that needs more approvals gets a proposal instead. */
  resolveLogFork(alertId: string): Promise<ApprovalResult>;
}
