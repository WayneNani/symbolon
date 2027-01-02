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
 * - The user answers a page's passkey request here only, never in the browser (BX-46). The backend owns its timeout.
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

/** One release to a pairing (spec/14 BX-42): a login, a TOTP code or a sign-in with a passkey. No value. */
export interface BrowserRelease {
  /** ISO 8601. */
  at: string;
  origin: string;
  itemId: string;
  /** The item's title at the release. */
  title: string;
  kind: 'login' | 'totp' | 'passkey';
}

/** The release log of a pairing, newest first. */
export interface BrowserReleaseLog {
  /** null for a log kept from its start; else the time a damaged log was replaced (older releases are unknown). */
  since: string | null;
  releases: BrowserRelease[];
}

/** What a question about a passkey shows, and how the app asks for the user (spec/29 PA-5). */
export interface PasskeySite {
  rpId: string;
  /** The host of the page, with its port if it has one; it may differ from rpId. */
  host: string;
  /** "tpm2" and "security-key" take a PIN, another key store asks by itself, "" asks for nothing. */
  verify: string;
  /** The page insists on a check that this device cannot make. */
  unverifiable: boolean;
}

export interface PasskeyChoice {
  itemId: string;
  credentialId: string;
  account: string;
  title: string;
  vault: string;
  /** Others can write in the vault, or another account wrote the item last (PA-11). */
  foreign: boolean;
}

/** A place for a new passkey: a login of the page, or a vault (title "") for a new item. */
export interface PasskeyTarget {
  id: string;
  title: string;
  username: string;
  vault: string;
  /** Every reader of the vault can sign in with the passkey (PA-11). */
  shared: boolean;
  suggested: boolean;
}

export interface PasskeySignIn extends PasskeySite {
  choices: PasskeyChoice[];
}

export interface PasskeyCreation extends PasskeySite {
  account: string;
  /** The page knows the passkey `existing` and wants no second one. */
  excluded: boolean;
  existing: PasskeyChoice | null;
  items: PasskeyTarget[];
  vaults: PasskeyTarget[];
}

/** The passkey request of a page that the app shows (spec/14 BX-46, BX-47). */
export interface PasskeyPrompt {
  id: string;
  /**
   * "unlock": a browser waits for the unlock. "loading": the app loads for it. "orphan": the request has ended without the
   * user: the passkey in itemId was saved without the page, with maybeSaved it may have been, else the page just gave up.
   */
  kind: 'unlock' | 'loading' | 'sign-in' | 'create' | 'orphan';
  browser: string;
  rpId: string;
  itemId: string;
  /** Set for "sign-in". */
  signIn: PasskeySignIn | null;
  /** Set for "create". */
  creation: PasskeyCreation | null;
  /** The last attempt to save failed, but the passkey may have arrived. */
  maybeSaved: boolean;
  /** An attempt to save verified the user: another one takes no PIN. */
  verified: boolean;
  /** How many more PINs the security key takes, after "pin-invalid". */
  keyTries: number;
}

/** How the user leaves a prompt without a passkey: the browser asks elsewhere, the page stops, or it learns of the one here. */
export type PasskeyDismissal = 'elsewhere' | 'cancelled' | 'exists';

export interface BrowserBackend {
  /** The command that connects the browsers of this computer to the app (BX-32); "" if it is not known. */
  getSetup(): Promise<string>;
  /** Copies the command of getSetup. */
  copySetup(): Promise<void>;
  /** The open pairing dialog, null if there is none. Not user activity (called on every event). */
  getPairing(): Promise<BrowserPairingRequest | null>;
  answerPairing(id: string, code: string): Promise<BrowserPairingAnswer>;
  denyPairing(id: string): Promise<void>;
  listExtensions(): Promise<BrowserExtension[]>;
  removeExtension(id: string): Promise<void>;
  /** The release log of a pairing (BX-42); "not-found" for a removed pairing. */
  listReleases(id: string): Promise<BrowserReleaseLog>;
  /** Called whenever a pairing dialog opens or closes; returns the unsubscribe function. */
  onPairing(listener: () => void): () => void;
  /** The passkey request to show, null without one; "unlock" only while locked. Not user activity. */
  getPasskey(): Promise<PasskeyPrompt | null>;
  /** Signs in with a choice. pin is "" where `verify` takes none. After an error the prompt stays open. */
  confirmPasskey(id: string, itemId: string, credentialId: string, pin: string): Promise<void>;
  /** Saves the passkey in a target. After an error the prompt stays open; another call first looks whether it arrived. */
  savePasskey(id: string, target: string, pin: string): Promise<void>;
  /** Closes the prompt; "not-found" if it is closed already. */
  dismissPasskey(id: string, result: PasskeyDismissal): Promise<void>;
  /** Called whenever the passkey prompt changes; returns the unsubscribe function. */
  onPasskey(listener: () => void): () => void;
}
