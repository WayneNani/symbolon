/**
 * Auto-Type of the desktop app (spec/25, AP 4.3): part of the VaultBackend contract as `VaultBackend.autoType`. Hosts
 * without it (the extension, the preview without the option) show no Auto-Type.
 *
 * Rules for implementations (in addition to types.ts):
 * - Off until the user switches it on on this device (TY-1); sequences are device-local (TY-2).
 * - A sequence consists of the tokens {USERNAME} {PASSWORD} {TOTP} {TAB} {ENTER} {DELAY:ms} only, no text (TY-4);
 *   the backend checks it, the UI only shows the rejection.
 * - `run` resolves the values in the backend and never returns one: the UI learns only the outcome (TY-16).
 */

/** Why Auto-Type cannot type on this device. */
export type AutoTypeReason = '' | 'unsupported' | 'x11' | 'not-wayland' | 'no-portal';

export interface AutoTypeStatus {
  enabled: boolean;
  available: boolean;
  reason: AutoTypeReason;
  defaultSequence: string;
  /** Seconds between the click and the first key (TY-13). */
  countdownSeconds: number;
}

export interface ItemAutoType {
  sequence: string;
  /** False when the item uses the default sequence. */
  custom: boolean;
}

/** Abort reasons of a run that started (TY-15). */
export type AutoTypeAbort = 'focus' | 'cancelled' | 'locked' | 'keyboard' | 'closed';

export interface AutoTypeResult {
  outcome: 'typed' | 'aborted';
  reason: '' | AutoTypeAbort;
  /** Tokens of the sequence completed. */
  tokens: number;
}

export interface AutoTypeBackend {
  getStatus(): Promise<AutoTypeStatus>;
  /** Rejects "unavailable" on a platform without Auto-Type. Switching off ends the portal session. */
  setEnabled(enabled: boolean): Promise<void>;
  getItem(itemId: string): Promise<ItemAutoType>;
  /** "" restores the default; rejects "invalid" for a sequence outside the grammar. */
  setItem(itemId: string, sequence: string): Promise<void>;
  /**
   * Asks the system for keyboard access if needed (its own dialog), hides the window, waits the countdown and types.
   * Rejects "unavailable" (off, platform), "invalid" (a value that cannot be typed, a run in progress), "not-found"
   * (a value missing), "cancelled" (access refused), "quota"; resolves the outcome of a run that started.
   */
  run(itemId: string): Promise<AutoTypeResult>;
  /** Stops a run in progress. */
  cancel(): Promise<void>;
}
