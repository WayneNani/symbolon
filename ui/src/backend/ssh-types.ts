/**
 * The SSH agent of the desktop app (spec/09, AP 2.12): part of the VaultBackend contract as `VaultBackend.ssh`.
 * Hosts without an agent (the extension) leave it out and the UI shows no SSH screens.
 *
 * Rules for implementations (in addition to types.ts):
 * - Private keys never reach the UI. `getKey` returns the public side only; the public key is copied through
 *   `copyPublicKey` (the backend writes the clipboard).
 * - Which keys load is a device-local setting (SA-7); nothing here changes the item.
 * - A confirmation shows what the agent parsed from the signed data itself (S16): kind, user, namespace and the
 *   destination host key. The requesting program is best effort and display only. All strings are display data.
 * - A confirmation not answered within its time counts as denied; the backend decides that, not the UI.
 */
import type { CopyResult } from './types';

/** Why the agent is not serving: another agent holds the socket, the socket failed, or a file or sync failed. */
export type SshAgentProblem = 'busy' | 'unavailable' | 'integrity';

export interface SshAgentStatus {
  /** False where the app runs no agent (no socket path). */
  available: boolean;
  /** The user's switch; keys set to load stay set while it is off. */
  enabled: boolean;
  /** The socket is open. */
  running: boolean;
  /** Path for SSH_AUTH_SOCK and IdentityAgent; null without an agent. */
  socket: string | null;
  problem: SshAgentProblem | null;
  loadedKeys: number;
}

/** How this device loads a key: not, at every unlock, or once until the app locks. */
export type SshLoad = 'off' | 'always' | 'once';
export const SSH_LOADS: readonly SshLoad[] = ['off', 'always', 'once'];

export interface SshKeyInfo {
  /** e.g. "ssh-ed25519"; empty when problem is "invalid". */
  keyType: string;
  /** SHA256 fingerprint; empty when problem is "invalid". */
  fingerprint: string;
  /** The authorized_keys line. */
  publicKey: string;
  comment: string;
  /** "invalid": the item holds no loadable key; "key-changed": not the key enabled on this device. */
  problem: 'invalid' | 'key-changed' | null;
  /** False where the app runs no agent. */
  available: boolean;
  load: SshLoad;
  /** 0: until the app locks. */
  lifetimeMinutes: number;
  /** Listed while the app is locked; a signature request unlocks the app. */
  onDemand: boolean;
  /** In the agent now. */
  loaded: boolean;
  /** Every signature asks first. */
  confirm: boolean;
  /** This device signs Git commits with the key. */
  gitSigning: boolean;
  /** The commands that make Git sign with the key; empty when problem is "invalid". */
  gitSetup: string;
}

/** The kinds of keys the app makes, the recommended one first. */
export type SshKind = 'ed25519' | 'ecdsa' | 'rsa';
export const SSH_KINDS: readonly SshKind[] = ['ed25519', 'ecdsa', 'rsa'];

export interface SshKeySettings {
  load: SshLoad;
  lifetimeMinutes: number;
  onDemand: boolean;
}

export type SshSignKind = 'login' | 'signature' | 'unknown';

/** One signature request of the local log (spec/09 SA-20), newest first. */
export interface SshLogEntry {
  at: string;
  fingerprint: string;
  /** Title of the item of a loaded key; null for other keys. */
  title: string | null;
  kind: SshSignKind;
  user: string;
  namespace: string;
  /** Fingerprint of the destination host key; empty without a session binding. */
  destination: string;
  forwarded: boolean;
  program: string;
  allowed: boolean;
  /** Why a request was refused (an internal reason word, shown as is). */
  reason: string;
}

/** The open confirmation dialog of the agent (spec/09 SA-18). */
export interface SshConfirmation {
  id: string;
  /** Title of the item; may be empty. */
  title: string;
  comment: string;
  fingerprint: string;
  kind: 'login' | 'signature';
  user: string;
  namespace: string;
  /** Fingerprint of the destination host key; empty without a session binding. */
  destination: string;
  forwarded: boolean;
  /** The client did not bind the session: the destination is unknown. */
  unbound: boolean;
  program: string;
  /** ISO 8601 time at which the request counts as denied. */
  expiresAt: string;
}

export type SshDecision = 'once' | 'ten-minutes' | 'deny';

export interface SshAgentBackend {
  getAgent(): Promise<SshAgentStatus>;
  setAgentEnabled(enabled: boolean): Promise<void>;
  /** The public side of an ssh-key item and how this device loads it. Rejects "invalid" for other item types. */
  getKey(itemId: string): Promise<SshKeyInfo>;
  /** Rejects "invalid" for a lifetime outside 0…10080 minutes or an item without a loadable key. */
  setKey(itemId: string, settings: SshKeySettings): Promise<void>;
  copyPublicKey(itemId: string): Promise<CopyResult>;
  /** Makes a new key as an item of a vault and returns the item's id. */
  generateKey(vaultId: string, title: string, comment: string, kind: SshKind): Promise<string>;
  /** Writes the private key into a file the user chooses, after asking for the user; false when cancelled. */
  saveKey(itemId: string, pin: string): Promise<boolean>;
  /** Lets this device sign Git commits with the key shown and copies SshKeyInfo.gitSetup; "changed" if it is another key now. */
  setUpGitSigning(itemId: string, fingerprint: string): Promise<CopyResult>;
  getLog(): Promise<SshLogEntry[]>;
  /** The open dialog, or null. */
  getConfirmation(): Promise<SshConfirmation | null>;
  /** Rejects "not-found" when the dialog is no longer open. */
  answerConfirmation(id: string, decision: SshDecision): Promise<void>;
  /** Called when a dialog opens or closes, or a request waits for the unlock. Returns an unsubscribe function. */
  onRequest(listener: () => void): () => void;
}
