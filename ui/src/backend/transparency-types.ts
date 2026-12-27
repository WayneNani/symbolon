/** The transparency log of account logs (spec/20 §5, OI-203). Optional on VaultBackend. */

/** A configured witness and its newest verified co-signature. */
export interface WitnessView {
  name: string;
  /** Its verifier keys (spec/20 CO-1). */
  keys: string[];
  /** One of the keys is an ML-DSA-44 key; otherwise the witness is classical only. */
  postQuantum: boolean;
  /** The co-signature that the server relays does not count (CO-4). */
  invalid: boolean;
  /** The tree size it co-signed. */
  size: number;
  at: string | null;
  /** No co-signature for 24 hours (TL-9). */
  stale: boolean;
}

/** The evidence of an alarm (TL-7). */
export interface TransparencyAlarm {
  kind: 'rollback' | 'split' | 'conflict' | 'unlogged' | 'mismatch';
  at: string | null;
  /** The view's size and the other size involved. */
  size: number;
  other: number;
  /** The account it concerns, "" for an alarm about the tree. */
  account: string;
  /** This device holds the signed statements of the server that prove it (saveEvidence). */
  evidence: boolean;
}

/** A conflict kept as evidence (TL-3a). */
export interface ConflictView {
  index: number;
  seq: number;
  account: string;
  acknowledged: boolean;
}

export interface TransparencyView {
  /** False while the app reads its own copy: the view is not scanned. */
  on: boolean;
  /** The generation of the tree (CL-1). */
  generation: number;
  size: number;
  /** The size covered by `threshold` co-signatures (TL-5). */
  witnessed: number;
  threshold: number;
  /** Fewer of them must be post-quantum capable than by default (CO-6). */
  pqLow: boolean;
  witnesses: WitnessView[];
  alarm: TransparencyAlarm | null;
  conflicts: ConflictView[];
  /** This account's newest entry is unwitnessed for 24 hours (TL-9). */
  ownStale: boolean;
  /** The verdict on the own account log (TL-4, TL-10). */
  own: 'exact' | 'unwitnessed' | 'contradicted' | 'unknown';
  /** The code of the last scan's failure other than an alarm. */
  problem: string | null;
}

export interface TransparencyBackend {
  /** Scans the tree (TL-3b) and returns the status. */
  getTransparency(): Promise<TransparencyView>;
  /**
   * Sets the witnesses this device requires (TL-5): their verifier keys (the keys of one name are one witness) and how
   * many witnesses must co-sign; none and 0 switch witnesses off. Rejects "invalid" for a malformed key, more than 8
   * witnesses, a key twice or a threshold out of range, "unavailable" while the app reads its own copy.
   */
  setWitnesses(keys: string[], threshold: number): Promise<void>;
  /**
   * Takes a new generation of the tree that the operator announced on another channel (CL-1). Rejects "invalid" unless
   * it is higher than the current one, "tree-generation" if the server does not run it.
   */
  confirmGeneration(generation: number): Promise<void>;
  /** Shows the save dialog and writes the evidence of the alarm, for others to check. Resolves false when the user cancelled. */
  saveEvidence(): Promise<boolean>;
}

/** At most this many witnesses (spec/20 TL-5). */
export const MAX_WITNESSES = 8;
