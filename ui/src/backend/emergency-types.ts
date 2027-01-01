/**
 * Emergency access (spec/12): trusted people who open the account together after a waiting period in which the owner can veto,
 * and what this account does as a trustee of others. Optional like `ssh`.
 */

export interface EmergencySetup {
  /** Names of the trustees. */
  trustees: string[];
  /** So many of them have to agree. */
  threshold: number;
  waitDays: number;
  /** False while the trustees do not hold their shares: finishEmergency uploads them. */
  ready: boolean;
}

/** An account that chose this one as a trustee; threshold 0: its log could not be checked. */
export interface EmergencyTrust {
  accountId: string;
  name: string;
  threshold: number;
  waitDays: number;
}

/**
 * A request: "own" is against this account, "mine" was made by it. The others ask this trustee: "waiting" until releaseAt,
 * "ready" to approve, "released" already, "unchecked" for now, or "invalid" (not genuine).
 */
export interface EmergencyRequest {
  id: string;
  /** Names the request behind the id for approveEmergency. */
  hash: string;
  state: 'own' | 'mine' | 'waiting' | 'ready' | 'released' | 'unchecked' | 'invalid';
  ownerId: string;
  owner: string;
  requester: string;
  seen: string | null;
  releaseAt: string | null;
  /** For "mine": the shares there are, the own one included, and how many it takes; else 0. */
  shares: number;
  needed: number;
}

export interface EmergencyView {
  setup: EmergencySetup | null;
  trusts: EmergencyTrust[];
  requests: EmergencyRequest[];
  /** The server lists more than this version reads. */
  incomplete: boolean;
}

export interface EmergencyBackend {
  getEmergency(): Promise<EmergencyView>;
  /** accountIds are compared contacts. */
  setupEmergency(accountIds: string[], threshold: number, days: number): Promise<void>;
  finishEmergency(): Promise<void>;
  /** Ends the own emergency access and refuses the open requests; the account keys change. */
  revokeEmergency(): Promise<void>;
  requestEmergency(ownerId: string): Promise<void>;
  /** Approves the request shown with this hash; "changed" if the server shows another one now. */
  approveEmergency(requestId: string, hash: string): Promise<void>;
  /**
   * Opens the owner's account beside the own one, which locks; handle is the owner's name at the server ("not-found" for
   * another account, "account-open" when it is open here already). tpmPin is the new PIN if the TPM is to keep its key, as it
   * must when it keeps the own one.
   */
  openEmergency(requestId: string, handle: string, tpmPin: string | null): Promise<void>;
  /** Changes to another account of SetupState.accounts while the app is locked. "" is the own one, also when it has to be set up. */
  switchAccount(accountId: string): Promise<void>;
  /** Removes another account than the own one from this device while the app is locked. */
  removeAccount(accountId: string): Promise<void>;
}
