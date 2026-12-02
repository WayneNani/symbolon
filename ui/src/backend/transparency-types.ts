/** The transparency log of account logs (spec/20 §5, OI-203). Optional on VaultBackend. */

/** A configured witness and its newest verified co-signature. */
export interface WitnessView {
  /** The witness key id, 64 hex digits. */
  kid: string;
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
  size: number;
  /** The size covered by `threshold` co-signatures (TL-5). */
  witnessed: number;
  threshold: number;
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
   * Sets the witnesses this device requires (TL-5): key ids of 64 hex digits and how many of them must co-sign; none
   * and 0 switch witnesses off. Rejects "invalid" for a malformed key id, more than 8, a key twice or a threshold out
   * of range, "unavailable" while the app reads its own copy.
   */
  setWitnesses(kids: string[], threshold: number): Promise<void>;
}

/** At most this many witnesses (spec/20 TL-5). */
export const MAX_WITNESSES = 8;
