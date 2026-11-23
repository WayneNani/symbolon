/**
 * The browser extension's channel of the desktop app (spec/14, AP 2.4): part of the VaultBackend contract as
 * `VaultBackend.browser`. Hosts without it (the preview without the option, the extension itself) leave it out and
 * the UI shows no browser screens.
 *
 * Rules for implementations (in addition to types.ts):
 * - The pairing dialog never shows the extension's code (BX-11): the user types it; a match returns the second code
 *   (`code`), which the UI shows for typing into the extension.
 * - The backend owns the timeout, the three tries and the limit on denials; the UI only shows the current dialog.
 * - Caller and program are claims of the native-messaging host, display only.
 */

/** The open pairing dialog of an extension. */
export interface BrowserPairingRequest {
  id: string;
  /** "chromium" or "firefox". */
  browser: string;
  /** The extension origin or add-on id the host reported. */
  caller: string;
  /** The browser's program as the host saw it; may be empty. */
  program: string;
  triesLeft: number;
  /** ISO 8601 time at which the dialog counts as denied. */
  expiresAt: string;
}

/** The result of a typed code: paired (with the code for the extension) or the tries left (0: denied). */
export interface BrowserPairingAnswer {
  paired: boolean;
  code: string;
  triesLeft: number;
}

/** A paired extension (spec/14 BX-13). */
export interface BrowserExtension {
  id: string;
  browser: string;
  caller: string;
  /** ISO 8601. */
  created: string;
}

export interface BrowserBackend {
  /** The open pairing dialog, null if there is none. Not user activity (called on every event). */
  getPairing(): Promise<BrowserPairingRequest | null>;
  answerPairing(id: string, code: string): Promise<BrowserPairingAnswer>;
  denyPairing(id: string): Promise<void>;
  listExtensions(): Promise<BrowserExtension[]>;
  removeExtension(id: string): Promise<void>;
  /** Called whenever a pairing dialog opens or closes; returns the unsubscribe function. */
  onPairing(listener: () => void): () => void;
}
