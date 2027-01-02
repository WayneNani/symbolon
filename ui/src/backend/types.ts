/**
 * The only interface between the UI and the rest of Symbolon.
 *
 * The UI never talks to the network, never holds keys and never decrypts anything. Every value it shows comes
 * through a VaultBackend: in the desktop app the Wails bindings (AP 2.2) implement it on top of the Go core, in the
 * browser extension the native-messaging bridge (AP 2.4), in tests and the dev preview the in-memory FakeBackend.
 *
 * Rules for implementations (they are the contract the UI relies on):
 * - Lists and item details never contain concealed values. A concealed field has `value: null`; its plaintext only
 *   leaves the backend through `revealField`, on an explicit user action.
 * - Copying goes through `copyField`/`copyTotpCode`; the backend writes the clipboard and clears it after
 *   `clearsAfterSeconds`.
 * - URLs are only opened by `openUrl` (the backend validates the scheme and opens the system browser).
 * - History diffs carry no secret values either: a secret DiffEntry has `old` and `new` null; its values leave the
 *   backend only through `revealDiffValue`, on an explicit user action. TOTP and passkey values never leave it.
 * - File contents never pass through the UI: `addAttachment` and `saveAttachment` show the operating system's file
 *   dialogs, encrypt or verify in the backend and read or write the file there.
 * - Trashed items appear only in `listTrash`; lists, search, the palette and `getItem` never return them.
 * - Errors are `BackendError`s with a code; their message is never shown and must not contain secrets.
 * - All strings are display data. The UI renders them as text, never as HTML, CSS or URLs to load.
 * - The security report is computed by the backend on the client (spec/10): it names items and numbers, never a
 *   password, a hash or a hash prefix. The UI never computes health itself and never talks to the network.
 * - Setup (pairing this installation as a new device) and sync run in the backend too: the UI only passes the
 *   server origin, the account handle and a device name, and shows the pairing code the backend returns.
 */

import type { AccountBackend } from './account-types';
import type { BrowserBackend } from './browser-types';
import type { AutoTypeBackend } from './autotype-types';
import type { IconBackend } from './icon-types';
import type { LinksBackend } from './links-types';
import type { SecurityKeyBackend } from './securitykey-types';
import type { SettingsBackend } from './settings-types';
import type { AgentBackend } from './agent-types';
import type { AccessRequest, SharingBackend } from './sharing-types';
import type { SshAgentBackend } from './ssh-types';
import type { TransferMethods } from './transfer-types';
import type { TransparencyBackend } from './transparency-types';
import type { ImportBackend } from './import-types';
import type { ContactsBackend } from './contacts-types';
import type { ConsentBackend } from './consent-types';
import type { EmergencyBackend } from './emergency-types';
import type { ForksBackend } from './forks-types';
import type { ExportBackend } from './export-types';
import type { IdPBackend } from './idp-types';
import type { FamilyBackend, OrgGroupView } from './family-types';

/** Item types of core/items (spec 04 §1). "tombstone" never reaches the UI. */
export const ITEM_TYPES = ['login', 'note', 'totp', 'card', 'identity', 'ssh-key', 'api-key', 'file'] as const;
export type ItemType = (typeof ITEM_TYPES)[number];

/** Field kinds of core/items. Every kind is display data only. */
export const FIELD_KINDS = [
  'text',
  'hidden',
  'email',
  'phone',
  'date',
  'username',
  'password',
  'pin',
  'card-holder',
  'card-number',
  'card-expiry',
  'card-cvv',
  'given-name',
  'family-name',
  'address',
  'company',
  'ssh-private-key',
  'ssh-public-key',
  'passphrase',
  'api-key',
  'api-secret',
] as const;
export type FieldKind = (typeof FIELD_KINDS)[number];

export type Platform = 'mac' | 'windows' | 'linux';
export type UnlockMethod = 'touch-id' | 'windows-hello' | 'polkit' | 'security-key';

export interface AppInfo {
  platform: Platform;
  unlockMethod: UnlockMethod;
  /** True for the dev preview with sample data; the UI shows a banner. */
  preview: boolean;
}

export type LockState = 'locked' | 'unlocked';

/** Whether this installation holds a device: "new" (none yet), "pairing" (waiting for the other device), "ready". */
export type SetupKind = 'new' | 'pairing' | 'ready';
/** Where the backend keeps the key of this device (spec 07 §2.4). */
export type KeyStoreKind = 'secret-service' | 'secure-enclave' | 'file' | 'tpm2';

export interface SetupState {
  kind: SetupKind;
  /** The key store of the device (or of a new one); null when there is none and setup is impossible. */
  keyStore: KeyStoreKind | null;
  /** The pairing code while kind is "pairing", else null. */
  code: string | null;
  /** The accounts of this installation if there are several (EmergencyBackend.openEmergency), else empty. */
  accounts: AccountChoice[];
}

/** An account of this installation; id is "" for its own one. */
export interface AccountChoice {
  id: string;
  handle: string;
  current: boolean;
}

export interface PairingRequest {
  /** Server origin, e.g. https://vault.example.org. */
  server: string;
  /** Account handle. */
  handle: string;
  /** Name of this device as the other devices show it. */
  deviceName: string;
  /**
   * The account's passkey RP ID (spec/02 RI-1); "" is symbolon.space. Only AccountBackend.beginKeyPairing reads it (the
   * keys' anchors need it before the device joins); startPairing takes it from the other device.
   */
  rpId: string;
  /** The new PIN if the TPM is to protect the device (TPMBackend); without it the system's key store does. */
  tpmPin?: string;
}

/** The TPM as the key store of this device (spec/07 KS-25). */
export interface TPMStatus {
  /** This computer has a TPM that the app reaches. */
  available: boolean;
  /** Why it cannot be used now: "tpm-access", "tpm-locked", "tpm-unfit" …; null if it can. */
  problem: BackendErrorCode | null;
  /** The fewest characters of a new PIN. */
  minPin: number;
  /** The chip limits the guesses of a thief. */
  limited: boolean;
  /** How many wrong PINs the chip takes before it locks. */
  attemptsLeft: number;
}

/** The TPM of the computer as the key store of the device (spec/07 KS-25). Works while locked. */
export interface TPMBackend {
  getTPM(): Promise<TPMStatus>;
  /** Unlocks a device whose key store is "tpm2". Rejects "tpm-pin" for a wrong PIN and "tpm-locked" after too many. */
  unlockWithPIN(pin: string): Promise<void>;
}

export interface PairingCode {
  /** The code the user types on a device of the account (spec 05 §3; 130 bits). Display data only. */
  code: string;
}

/** A QR code to draw: `path` is an SVG path of the dark modules, `size` the units a side with the white border. */
export interface QRCode {
  size: number;
  path: string;
}

export interface SyncStatus {
  /** "offline": the server could not be reached; "error": a sync was refused (see problem). */
  /** "syncing": the first sync after the unlock runs; until onSynced the items come from this device's own copy. */
  state: 'ok' | 'offline' | 'error' | 'syncing';
  /** ISO 8601 time of the last complete sync, null before the first. */
  lastSync: string | null;
  problem: BackendErrorCode | null;
  /** An unconfirmed device reads only (spec 07 UC-2). */
  device: 'confirmed' | 'unconfirmed';
  /** Vaults that could not be synced; the others are usable. */
  failedVaults: string[];
  /** A pending rotation this device cannot complete (unconfirmed, forked or offline); another device or a later sync does. */
  maintenancePending: boolean;
  /** The app reads this device's own validated copy (server unreachable or forked at unlock, spec 07 CS-19): read-only. */
  localCopy: boolean;
}

/** Where a vault appears in the sidebar. */
export type VaultSection = 'personal' | 'family' | 'team' | 'secrets';

/** A fixed palette; backend data never becomes CSS. */
export const ACCENT_COLORS = ['blue', 'orange', 'purple', 'green', 'yellow', 'teal', 'red', 'gray'] as const;
export type AccentColor = (typeof ACCENT_COLORS)[number];

export interface VaultSummary {
  id: string;
  name: string;
  section: VaultSection;
  color: AccentColor;
  itemCount: number;
  /** False for read-only shares; the editor offers only writable vaults. */
  writable: boolean;
}

export interface Overview {
  vaults: VaultSummary[];
  allCount: number;
  favoriteCount: number;
  /** Number of password problems (badge on "Sicherheit"). */
  securityAttention: number;
  /** Number of items in the trash (sidebar entry "Papierkorb"). */
  trashCount: number;
  /** Entries of the notification area (badge on "Meldungen"). */
  alerts: number;
  /** A transparency alarm, an open break-glass request or an emergency request stands. */
  alarm: boolean;
  /** Vaults that wait for the acceptance of their owner (consent-types.ts); moreWaiting: there are more. */
  waiting: number;
  moreWaiting: boolean;
  /** The tags in use with the number of their items, the most used first. */
  tags: { name: string; count: number }[];
  /** The places of the ways to sign in, by name. */
  places: string[];
}

export type ItemBadge = 'passkey' | '2fa' | 'shared' | 'exposed' | 'reused' | 'weak' | 'old';

export interface ItemSummary {
  id: string;
  vaultId: string;
  /** null: an item type this client does not know (IT-9); it is shown but never interpreted. */
  type: ItemType | null;
  title: string;
  subtitle: string;
  badges: ItemBadge[];
  favorite: boolean;
  /** Field copied by the palette shortcut (usually the password); null if there is none. */
  copyFieldId: string | null;
}

export type ListScope =
  | { kind: 'all' }
  | { kind: 'favorites' }
  | { kind: 'recent' }
  | { kind: 'vault'; vaultId: string }
  | { kind: 'tag'; tag: string };

/** Filter chips of the item list. "passkey" means items with a stored passkey. */
export const LIST_FILTERS = ['all', 'login', 'passkey', 'card', 'note', 'ssh-key', 'api-key'] as const;
export type ListFilter = (typeof LIST_FILTERS)[number];

export interface ListQuery {
  scope: ListScope;
  /** Free-text search; the backend searches decrypted items locally (the server never sees queries). */
  text: string;
  filter: ListFilter;
}

export interface FieldView {
  id: string;
  kind: FieldKind;
  /** User-defined label; null means the default label of the kind. */
  label: string | null;
  concealed: boolean;
  /** null if and only if the field is concealed. */
  value: string | null;
}

export interface TotpView {
  issuer: string | null;
  account: string | null;
}

export interface PasskeyView {
  rpId: string;
  userName: string | null;
}

/** Ways to sign in that are outside the item (spec/04 IT-16), in the order the editor offers them. */
export const SIGN_IN_KINDS = ['security-key', 'passkey', 'totp', 'push', 'phone', 'email', 'codes', 'other'] as const;
export type SignInKind = (typeof SIGN_IN_KINDS)[number];

export interface SignInWay {
  kind: SignInKind;
  /** The user's name of the place ("YubiKey A"), "" if they gave none. */
  where: string;
}

/** A place with the logins that have a way there. */
export interface SignInPlace {
  name: string;
  /** only: the login has no way elsewhere, so that without the place the user is locked out. */
  items: { itemId: string; title: string; kinds: SignInKind[]; only: boolean }[];
}

/** The passkeys on a security key, and the logins that name the key for one that was not found on it. */
export interface KeyPasskeys {
  passkeys: KeyPasskey[];
  missing: ItemSummary[];
}

export interface KeyPasskey {
  /** What the key says; long names may be shortened. */
  rpId: string;
  user: string;
  /** The writable logins of the website. */
  items: ItemSummary[];
  /** The login that the passkey belongs to, "" when the user has to say. */
  itemId: string;
  /** That login names the passkey already. */
  known: boolean;
}

export interface AttachmentView {
  id: string;
  /** File name from the authenticated AttachmentRef (spec 04 AT-3); display data only, never a path. */
  name: string;
  /** Media type from the AttachmentRef, e.g. "application/pdf"; display data only. */
  mediaType: string;
  /** Exact length in bytes. */
  size: number;
}

export type SharingState =
  | { kind: 'private' }
  | { kind: 'vault'; members: number }
  | { kind: 'group'; name: string; members: number }
  | { kind: 'people'; people: number };

export interface Modification {
  /** Display name of the author (from the verified account log). */
  by: string;
  device: string;
  /** ISO 8601 timestamp, or null where the format carries no time (revisions of the Go core, spec 04 §1). */
  at: string | null;
}

/** A verified, decrypted item without concealed values. */
export interface ItemDetail {
  id: string;
  vaultId: string;
  type: ItemType | null;
  title: string;
  urls: string[];
  fields: FieldView[];
  notes: string | null;
  tags: string[];
  totp: TotpView | null;
  passkey: PasskeyView | null;
  signIn: SignInWay[];
  attachments: AttachmentView[];
  favorite: boolean;
  sharing: SharingState;
  /** Number of versions in the item's history (spec 04 HI-2). */
  versions: number;
  lastModified: Modification;
}

/** An item in the trash (spec 04 TR-1). Its content stays readable for restore but is not shown. */
export interface TrashedItem {
  id: string;
  vaultId: string;
  type: ItemType | 'agent' | null;
  title: string;
  /** ISO 8601 timestamp of the move to the trash. */
  trashedAt: string;
  /** ISO 8601 timestamp after which clients purge the item: trashedAt + 30 days (TR-3). Empty: nobody purges it by itself, or it has passed. */
  purgeAt: string;
  /** False in read-only vaults: restoring and purging are writes (TR-6). */
  writable: boolean;
}

/** What a version did to the item. */
export type VersionChange = 'created' | 'changed' | 'trashed' | 'restored';

/** Paths of an item that a diff names (spec 04 HI-6). */
export type DiffPath =
  | 'type'
  | 'title'
  | 'url'
  | 'field'
  | 'notes'
  | 'totp'
  | 'passkey'
  | 'signin'
  | 'ssh'
  | 'agent'
  | 'tag'
  | 'attachment'
  | 'trashed';

/**
 * Paths that are compared as a whole: the diff names the change, `revealDiffValue` rejects them (HI-7). "ssh" are the
 * agent rules of an SSH key, "agent" the record of an agent with its rights.
 */
export const OPAQUE_PATHS: ReadonlySet<DiffPath> = new Set<DiffPath>(['totp', 'passkey', 'ssh', 'agent']);

export type DiffKind = 'added' | 'removed' | 'changed';

/** One verified version of an item. */
export interface VersionSummary {
  rev: number;
  /** Display name of the author (from the verified account log). */
  by: string;
  change: VersionChange;
  /** Paths changed against the previous version, each once; empty for "created". */
  changedPaths: DiffPath[];
  /** True for the current version. */
  current: boolean;
}

export interface ItemHistory {
  /** Newest first, the current version first. */
  versions: VersionSummary[];
  /** The server withheld older versions inside the verification window (spec 04 HI-4): the UI shows a warning. */
  withheld: boolean;
}

/** One change between two versions, computed in the backend from two verified plaintexts (HI-6, never by a server). */
export interface DiffEntry {
  /** Stable for the same pair of versions; used for `revealDiffValue`. */
  id: string;
  path: DiffPath;
  /** Kind of the field for path "field", of the way for "signin", otherwise null. */
  fieldKind: FieldKind | SignInKind | null;
  /** User-defined field label; null means the default label of the kind (or no label for other paths). */
  label: string | null;
  kind: DiffKind;
  /** Concealed field kinds, notes and OPAQUE_PATHS are secret (HI-6). */
  secret: boolean;
  /**
   * Value before (null for "added"). Always null for secret entries (like concealed fields, OPAQUE_PATHS)
   * and for "trashed" (added: moved to the trash, removed: restored).
   */
  old: string | null;
  /** Value after (null for "removed"); null in the same cases as `old`. */
  new: string | null;
}

export interface TotpCode {
  code: string;
  period: number;
  /** End of the validity window, milliseconds since the epoch. */
  validUntil: number;
}

export interface CopyResult {
  /** The backend clears the clipboard after this many seconds. */
  clearsAfterSeconds: number;
}

export interface DraftField {
  /** Existing field id, or null for a new field. */
  id: string | null;
  kind: FieldKind;
  label: string | null;
  /** New value. undefined keeps the stored value of an existing concealed field. */
  value: string | undefined;
}

export interface ItemDraft {
  type: ItemType;
  title: string;
  urls: string[];
  fields: DraftField[];
  notes: string;
  tags: string[];
  signIn: SignInWay[];
  /** Base32 TOTP secret. undefined keeps the stored secret (or none). */
  totpSecret: string | undefined;
  /** `ItemDetail.versions` of what the editor showed: then title and values count as checked (04 IT-18). */
  versions?: number;
}

/** Problems of a password (spec/10 §3–§5): they count towards the exit code of `symbolon health` as well. */
export type SecurityProblem = 'exposed' | 'reused' | 'weak';
/** Hints that are no problem (spec/10 §6, §7, HE-28a). */
export type SecurityHint = 'old' | 'totp-available' | 'passkey-available' | 'one-way' | 'weak-way';
export type SecurityCategory = SecurityProblem | SecurityHint;

export interface SecurityFinding {
  itemId: string;
  vaultId: string;
  title: string;
  category: SecurityCategory;
  /**
   * exposed: times seen in breaches; reused: items sharing the password (this one included); weak: estimated bits;
   * old: days since the last password change; 0 for the other hints.
   */
  detail: number;
}

/** State of the breach check (Have I Been Pwned, k-anonymity; spec/10 HE-23…HE-25). */
export type BreachCheckStatus = 'checked' | 'incomplete' | 'skipped' | 'off';

export interface BreachCheck {
  status: BreachCheckStatus;
  /** Passwords whose breach state is known. */
  checked: number;
  /** Passwords analysed. */
  total: number;
}

/**
 * Kinds of the notification area (OI-75, OI-203, OI-151). Conditions end only with their cause: a transparency alarm
 * (spec/20 TL-7) and unacknowledged conflicts (resolved only by the user's "accept" after the evidence was shown),
 * stale witnesses and an unwitnessed own entry (TL-9), devices whose gossip is not seen (07 XC-4), open requests
 * (15 BG-6) and failed access follow-ups. Events wait for "acknowledge": changes of the account log by another device
 * (AL-11), a break-glass release (BG-5), an expired grant this device revoked (TG-6) and another key for an account in
 * a handover (07 HO-2). A vault whose key was not changed after a removal (05 RV-7) is a condition, and so are the
 * sign-ins at the server that the account log does not list (05 RV-8; "end" ends one) and emergency requests against
 * the own account ("veto" removes the emergency access) or to it as a trustee (12 EA-20, EA-22). "contested": the
 * devices of the accounts in `name` kept changing the vault, so that a step of this device did not finish (05 RV-9).
 * "vault-contradiction": the changes of the vault contradict its log (04 HD-11); it is read-only on this device.
 * "broken-chain": the changes that the server serves for the vault do not validate (04 HD-12); this device does not use
 * it. "complete" changes the key that it still owes. "account-fork", "log-fork" and "server-behind": the server shows another
 * version of the account, of the vault or the org in `name`, or an older state (ForksBackend).
 */
export const ALERT_KINDS = [
  'transparency-alarm',
  'transparency-conflicts',
  'witness-stale',
  'own-unwitnessed',
  'account-change',
  'device-unseen',
  'breakglass-request',
  'access-request',
  'access-check-failed',
  'breakglass-released',
  'grant-expired',
  'rotation-pending',
  'key-conflict',
  'registration-recent',
  'registration-unknown',
  'registration-removed',
  'registration-changed',
  'registration-truncated',
  'registration-check-failed',
  'emergency-request',
  'emergency-used',
  'emergency-trustee',
  'emergency-more',
  'emergency-unverified',
  'emergency-truncated-own',
  'emergency-truncated',
  'emergency-check-failed',
  'contested',
  'org-invited',
  'vault-contradiction',
  'broken-chain',
  'vault-waits',
  'account-fork',
  'log-fork',
  'server-behind',
] as const;
export type AlertKind = (typeof ALERT_KINDS)[number];

export type AlertSeverity = 'alarm' | 'warning' | 'info';

/** The account-log entry types the notification area and the history show (AL-11). */
export type AccountChangeType = 'add-authority' | 'remove-authority' | 'rotate' | 'add-credential' | 'remove-credential' | 'set-min-version' | 'resolve-fork';

/** One entry of an account change. */
export interface AccountChange {
  seq: number;
  type: AccountChangeType;
  /** The authority an entry adds or removes, "" otherwise. */
  subject: string;
  /** Its kind: "device", "passkey", "recovery", "emergency" or "". */
  kind: string;
}

export interface SecurityAlert {
  id: string;
  kind: AlertKind;
  severity: AlertSeverity;
  /** Who or what it is about: signing devices, a device, an account, a witness key, the account of an alarm. */
  name: string;
  /** The vault of an access alert. */
  vault: string | null;
  /**
   * The alarm kind, the number of conflicts or of further requests, a request's reason (made safe to show), the kind of
   * a sign-in ("device", "passkey", "recovery", "emergency", "credential"), "unverified" for an emergency request that
   * does not verify, the owner's name for a request to a trustee, or an error code. For a contradicting vault: "some"
   * (`entries` names the items in doubt), "none", "unknown" (the server does not prove what the log names) or "short"
   * (the server withholds newer changes). For a damaged vault: a BrokenReason.
   */
  detail: string;
  /** The entries of an account change, in log order. */
  changes: AccountChange[];
  at: string | null;
  /** The end of a released access or the earliest release of a break-glass or emergency request. */
  until: string | null;
  /**
   * For a contradicting vault: the last change this device accepted and the one its log names, as number and short hash,
   * "" for none; null for other alerts.
   */
  own: string | null;
  named: string | null;
  /** The titles of the items in doubt. */
  entries: string[];
  /** The open request of an access alert, which SharingBackend answers; null for others and an emergency that was objected to. */
  request: AccessRequest | null;
  /** The decision that resolves it; null for a condition that ends only with its cause. */
  decision: AlertDecision | null;
}

// The account log says whether a device keeps its key in hardware, not what kind of device or hardware it is.
export type DeviceKind = 'device' | 'security-key' | 'synced-passkey';
export type KeyStorage = 'hardware' | 'prf-device-bound' | 'prf-synced' | 'software';

export interface DeviceView {
  id: string;
  name: string;
  /** The name in the account log when the user gave the device another one since (spec/05 SH-8a), "" otherwise. */
  registered: string;
  kind: DeviceKind;
  keyStorage: KeyStorage;
  current: boolean;
  /** ISO 8601 timestamp of the last activity, or null. */
  lastSeen: string | null;
  status: 'active' | 'review';
}

/** An entry of the security history: a change of the account log (AL-11). */
export interface SecurityEvent {
  id: string;
  kind: AccountChangeType;
  /** The kind of the authority an entry adds or removes, "" otherwise. */
  authorityKind: string;
  /** That authority, or the signers of other entries. */
  subject: string;
  at: string;
  /** The change waits for an acknowledgement in the notification area. */
  isNew: boolean;
}

export interface SecurityReport {
  exposed: number;
  reused: number;
  weak: number;
  old: number;
  /** Items whose site offers TOTP and that have none (spec/10 HE-28). */
  totpCapable: number;
  /** Items whose site offers passkeys and that have none (spec/10 HE-28). */
  passkeyCapable: number;
  /** Logins whose documented ways to sign in are all in one place, and those with codes by text message or mail (HE-28a). */
  oneWay: number;
  weakWay: number;
  breachCheck: BreachCheck;
  recoveryCodes: { remaining: number; total: number };
  findings: SecurityFinding[];
  devices: DeviceView[];
  events: SecurityEvent[];
}

/**
 * The UI asks before "end" (a sign-in at the server) and "veto" (an emergency request). "complete" changes the key that a
 * damaged vault still owes; the running operation asks itself (BrokenChain).
 */
export type AlertDecision = 'accept' | 'acknowledge' | 'end' | 'veto' | 'complete';

/** Why the changes of a vault do not validate: something that is no change, or a change that does not fit. */
export type BrokenReason = 'malformed' | 'invalid';

/**
 * The question of a running operation (spec/04 HD-12): may the new key of a vault name the end of changes that do not
 * validate? `change` and `hash` are that end as the server states it.
 */
export interface BrokenChain {
  id: string;
  vault: string;
  change: number;
  hash: string;
  reason: BrokenReason;
}

export interface VaultBackend extends TransferMethods {
  getAppInfo(): Promise<AppInfo>;
  /** Whether this installation holds a device. Hosts without setup (the extension) report "ready". */
  getSetup(): Promise<SetupState>;
  /** Starts pairing this installation as a new device and returns the code to type on another device. */
  startPairing(request: PairingRequest): Promise<PairingCode>;
  /** The QR code of a pairing code that this device shows (spec 05 PR-9). Rejects "invalid". */
  pairingQR(code: string): Promise<QRCode>;
  /** Waits until the other device accepted; then the backend is unlocked. Rejects "cancelled" after cancelPairing. */
  awaitPairing(): Promise<void>;
  cancelPairing(): Promise<void>;
  getSyncStatus(): Promise<SyncStatus>;
  syncNow(): Promise<SyncStatus>;
  getLockState(): Promise<LockState>;
  /** Unlocks with the platform method (biometrics, security key). Rejects with "cancelled" or "unlock-failed". */
  unlock(): Promise<void>;
  lock(): Promise<void>;
  /** Called on every lock state change, including auto-lock by the backend. Returns an unsubscribe function. */
  onLockChange(listener: (state: LockState) => void): () => void;
  /**
   * Called when the first sync after an unlock ended: with null when the app stays open, else with the failure for which
   * it locked again. Returns an unsubscribe function.
   */
  onSynced(listener: (failure: BackendErrorCode | null) => void): () => void;

  getOverview(): Promise<Overview>;
  listItems(query: ListQuery): Promise<ItemSummary[]>;
  getItem(itemId: string): Promise<ItemDetail>;
  revealField(itemId: string, fieldId: string): Promise<string>;
  copyField(itemId: string, fieldId: string): Promise<CopyResult>;
  getTotpCode(itemId: string): Promise<TotpCode>;
  copyTotpCode(itemId: string): Promise<CopyResult>;
  openUrl(itemId: string, urlIndex: number): Promise<void>;
  /** On every device of the account (spec 04 IT-17); "invalid": there are as many as one can have. */
  setFavorites(itemIds: string[], favorite: boolean): Promise<void>;

  generatePassword(): Promise<string>;
  createItem(vaultId: string, draft: ItemDraft): Promise<string>;
  updateItem(itemId: string, draft: ItemDraft): Promise<void>;

  /**
   * Shows the operating system's file picker, then encrypts and uploads the file in chunks (spec 04 §4.1) and
   * writes a new revision with it. No file bytes pass through the UI. Resolves null when the user cancelled.
   * Rejects with "quota" when the server's attachment quota is exhausted.
   */
  addAttachment(itemId: string): Promise<AttachmentView | null>;
  /**
   * Shows the operating system's save dialog, downloads and verifies every chunk and writes the file only when all
   * chunks verified (AT-10). Resolves false when the user cancelled. Rejects with "withheld" when the server does not
   * serve a chunk and with "integrity" when a chunk fails verification; no partial file is left behind.
   */
  saveAttachment(itemId: string, attachmentId: string): Promise<boolean>;
  /**
   * Saves a draft that a vault no longer takes ("write-lost") as a new item of the personal vault, only on the user's
   * explicit choice, and returns its id. `itemId` is the item the draft changes (null for a new one): fields without a
   * value are copied from it, attachments are not. Rejects "no-copies" when the policy of the vault's org forbids it.
   */
  saveToPersonal(itemId: string | null, draft: ItemDraft): Promise<string>;
  /** Writes a new revision without the attachment; earlier versions keep it until the item is purged (AT-11). */
  removeAttachment(itemId: string, attachmentId: string): Promise<void>;
  /**
   * Writes a new revision without the passkey for the website; earlier versions keep it. Rejects "not-found" when the item has
   * none, or another one than the app showed.
   */
  removePasskey(itemId: string): Promise<void>;

  /** Items in the trash, most recently trashed first. */
  listTrash(): Promise<TrashedItem[]>;
  /** Restores a trashed item (TR-2). */
  restoreItem(itemId: string): Promise<void>;
  /** Purges a trashed item for good (TR-4). Final; the UI asks for confirmation first. */
  purgeItem(itemId: string): Promise<void>;

  /** The verified history of a live item (HI-2, HI-3). */
  getHistory(itemId: string): Promise<ItemHistory>;
  /** Changes from version `fromRev` to version `toRev`, without secret values. Rejects "withheld" for withheld versions. */
  getDiff(itemId: string, fromRev: number, toRev: number): Promise<DiffEntry[]>;
  /**
   * The values of one secret diff entry, on an explicit user action only (HI-7). Rejects with "invalid" for
   * OPAQUE_PATHS, whose values are never shown.
   */
  revealDiffValue(itemId: string, fromRev: number, toRev: number, entryId: string): Promise<{ old: string | null; new: string | null }>;
  /**
   * Writes the content of an older verified version as a new version of the live item (spec 04 HI-8): its
   * attachments are carried over, the history stays. Rejects "withheld" for a version the server withholds and
   * "invalid" for the current version or a read-only vault. The UI asks first.
   */
  restoreVersion(itemId: string, rev: number): Promise<void>;
  /** The attachments of a verified version (HI-9); no file contents. */
  getVersionAttachments(itemId: string, rev: number): Promise<AttachmentView[]>;
  /** Like saveAttachment, for an attachment of a verified older version (HI-9, AT-10). */
  saveVersionAttachment(itemId: string, rev: number, attachmentId: string): Promise<boolean>;

  getSecurityReport(): Promise<SecurityReport>;
  /** Where the documented ways to sign in are, by name. */
  getSignInPlaces(): Promise<SignInPlace[]>;
  /** The notification area: alarms first, then warnings and notes. */
  getAlerts(): Promise<SecurityAlert[]>;
  /**
   * Applies the user's decision to an alert as getAlerts returned it. Rejects "not-found" when it is gone or changed,
   * "invalid" for a condition or another decision; "accept" of a transparency alarm rejects (and the alarm stays)
   * when the new scan finds one again.
   */
  resolveAlert(alertId: string, decision: AlertDecision): Promise<void>;
  /** The open question about damaged changes, null without one. The operation that asks goes on when it is answered. */
  getBrokenChain(): Promise<BrokenChain | null>;
  /** Answers it. Rejects "not-found" when it is closed already, for example by a lock. */
  answerBrokenChain(id: string, confirmed: boolean): Promise<void>;
  /** Called whenever such a question opens or closes. Returns an unsubscribe function. */
  onBrokenChain(listener: () => void): () => void;

  /** The SSH agent of the desktop app (ssh-types.ts). Optional: hosts without it show no SSH screens. */
  readonly ssh?: SshAgentBackend | undefined;
  /** The browser extension's channel of the desktop app (browser-types.ts). Optional like `ssh`. */
  readonly browser?: BrowserBackend | undefined;
  /** Website icons of the desktop app (icon-types.ts, spec/19). Optional like `ssh`: hosts without it show no icons. */
  readonly icons?: IconBackend | undefined;
  /**
   * Administration of the orgs the account owns or administers (spec/13 §4, AV-7). Optional: a host without it (the
   * extension) shows no admin screen.
   */
  readonly admin?: AdminBackend | undefined;
  /** Request links and share links (links-types.ts). Optional like `ssh`. */
  readonly links?: LinksBackend | undefined;
  /** Device-local settings (settings-types.ts). Optional like `ssh`. */
  readonly settings?: SettingsBackend | undefined;
  /** The security-key unlock of the desktop app (securitykey-types.ts, spec/07 KS-9). Optional like `ssh`. */
  readonly securityKey?: SecurityKeyBackend | undefined;
  /** The TPM as the key store (spec/07 KS-25). Optional like `ssh`. */
  readonly tpm?: TPMBackend | undefined;
  /** Approval per use for AI agents (agent-types.ts, spec/23 §5). Optional like `ssh`. */
  readonly agents?: AgentBackend | undefined;
  /** Auto-Type into other programs (autotype-types.ts, spec/25). Optional like `ssh`. */
  readonly autoType?: AutoTypeBackend | undefined;
  /** Account maintenance: new recovery codes (OI-75). */
  readonly account?: AccountBackend | undefined;
  /** The transparency log of account logs (transparency-types.ts, spec/20 §5). Optional like `ssh`. */
  readonly transparency?: TransparencyBackend | undefined;
  /** The import dialog of the desktop app (import-types.ts, spec/11 IE-24). Optional like `ssh`. */
  readonly importer?: ImportBackend | undefined;
  /** Exports and the encrypted backup (export-types.ts, spec/05 §15.2). Optional like `ssh`. */
  readonly exporter?: ExportBackend | undefined;
  /** Contacts and their safety numbers (contacts-types.ts, spec/13 AV-7a). Optional like `ssh`. */
  readonly contacts?: ContactsBackend | undefined;
  /** Vaults and sharing (sharing-types.ts, spec/05 §8). Optional like `ssh`. */
  readonly sharing?: SharingBackend | undefined;
  /** Vaults of accounts the user did not accept (consent-types.ts, spec/05 SH-11). Optional like `ssh`. */
  readonly consent?: ConsentBackend | undefined;
  /** The IdP login for orgs that require one (idp-types.ts, spec/24 IP-8a). Optional like `ssh`. */
  readonly idp?: IdPBackend | undefined;
  /** Emergency access (emergency-types.ts, spec/12). Optional like `ssh`. */
  readonly emergency?: EmergencyBackend | undefined;
  /** A server that shows something else than this device knows (forks-types.ts, spec/03 FR-4). Optional like `ssh`. */
  readonly forks?: ForksBackend | undefined;
}

/** Org roles (spec 03 §6). */
export type OrgRole = 'owner' | 'admin' | 'member';

/** An org this device knows, with the role of the account; "waiting": it is not admitted yet, or no member any more. */
export interface OrgSummary {
  id: string;
  name: string;
  myRole: OrgRole | 'waiting';
}

/**
 * One setting of an org policy with its value before and after a change (spec 13 PO-2, QR-5; equal in the policy
 * itself). The backend lists every setting; null is "not set", known is false for a key this version does not know.
 */
export interface PolicySetting {
  key: string;
  known: boolean;
  old: string | null;
  new: string | null;
  changed: boolean;
}

/** The policy and quorum of an org as the client validated them (AV-4). */
export interface OrgPolicyView {
  threshold: number;
  /** Number of owners and admins. */
  admins: number;
  settings: PolicySetting[];
  /** False when the policy has keys this client does not know or needs a newer client (PO-4, PO-5). */
  supported: boolean;
  unknownKeys: string[];
}

/** A member with role and, from its validated account log, its authorities (AV-1). */
export interface OrgMemberView {
  accountId: string;
  name: string;
  role: OrgRole;
  /** Pin state of the account (spec 02 PN-1); "me" for the own account. */
  pin: 'verified' | 'tofu' | 'seen' | 'me';
  hardwareDevices: number;
  softwareDevices: number;
  passkeys: number;
  recoveryCodes: number;
  /** Emergency access (spec 12): trusted people can open the account together. Not a recovery code. */
  emergencyAccess: number;
}

/** An invitation as the server lists it (a hint, AV-2). */
export interface InvitationView {
  id: string;
  state: 'open' | 'waiting';
  /** The account that redeemed it, null while open. */
  account: string | null;
  accountId: string | null;
}

/**
 * The change a quorum proposal makes with the values before it, decoded by the backend (QU-4). Names are display data;
 * keyState compares the key an account is added with to the one this device has pinned. "other" is a change this
 * version cannot show: it cannot be approved.
 */
export type ProposalChange =
  | { kind: 'set-role'; member: string; accountId: string; oldRole: string; role: string }
  | { kind: 'remove-member'; member: string; accountId: string; oldRole: string }
  | { kind: 'add-member'; member: string; accountId: string; role: string; key: string; keyState: 'pinned' | 'differs' | 'unpinned' }
  | { kind: 'set-threshold'; oldThreshold: number; threshold: number }
  | { kind: 'set-policy'; settings: PolicySetting[] }
  | { kind: 'resolve-fork'; seq: number; hash: string }
  | { kind: 'other'; type: string };

/** A relayed proposal as the client checked it against its validated org log (QR-4, AV-3). */
export interface ProposalView {
  id: string;
  status: 'open' | 'stale' | 'expired' | 'invalid';
  /** null when the proposal does not decode. */
  change: ProposalChange | null;
  approvers: string[];
  threshold: number;
  /** Approvals that did not verify (forged, replayed or re-based by the server) and are ignored. */
  forged: number;
  expiresAt: string | null;
  approvedByMe: boolean;
}

/** Who holds which org vault, for the vaults this client can validate (AV-5). */
export interface VaultAccessView {
  vaultId: string;
  vaultName: string;
  principals: { name: string; role: 'read' | 'write' | 'admin'; orgMember: boolean }[];
}

export interface OrgAdminView {
  org: OrgSummary;
  policy: OrgPolicyView;
  members: OrgMemberView[];
  groups: OrgGroupView[];
  invitations: InvitationView[];
  proposals: ProposalView[];
  access: VaultAccessView[];
  /** Accounts that left and are not done with (spec/13 OB-2): offboarding them again goes on and lists the items. */
  left: LeftMember[];
  /**
   * Entries the org log waits for, signed by accounts that replaced their identity and are no longer owner or admin
   * (spec/03 AN-4): the log is stuck for every member until releaseOrg. Proposals and invitations are empty then.
   */
  waiting: WaitingEntryView[];
}

export interface LeftMember {
  accountId: string;
  name: string;
}

/** An entry of a stuck org log; account is a name (display data). */
export interface WaitingEntryView {
  seq: number;
  type: string;
  account: string;
}

/** The outcome of a release: the accounts it accepted, and whether the log still waits for an owner or admin. */
export interface ReleaseResult {
  released: string[];
  stillWaiting: boolean;
}

/** Result of an approval: appended once the threshold was reached (QR-6). */
export interface ApprovalResult {
  appended: boolean;
  approvals: number;
  threshold: number;
}

/**
 * Org administration (spec/13 §4). Everything comes from validated logs except invitations (a server hint). Approving
 * shows the decoded change first (the UI confirms); the backend signs, and appends when the quorum is complete.
 */
export interface AdminBackend extends FamilyBackend {
  listOrgs(): Promise<OrgSummary[]>;
  getOrgAdmin(orgId: string): Promise<OrgAdminView>;
  approveProposal(orgId: string, proposalId: string): Promise<ApprovalResult>;
  /** Deletes a proposal from the relay; with cancel also appends an anchor so that it can never land (QR-7). */
  withdrawProposal(orgId: string, proposalId: string, cancel: boolean): Promise<void>;
  /**
   * Releases the accounts whose entries the last getOrgAdmin showed as waiting (AN-4), on the position shown; the UI
   * asked first. Rejects "invalid" when the log changed since (load the view again) or the account may not release.
   */
  releaseOrg(orgId: string): Promise<ReleaseResult>;
}

/** The error codes (vaultapp.Code); backend.test.ts compares them with the constants in Go. */
export const ERROR_CODES = [
  'locked',
  'not-found',
  'integrity',
  'invalid',
  'unavailable',
  'cancelled',
  'unlock-failed',
  /** The server did not serve data it must have (an attachment chunk, a previous version; spec 04 T1). */
  'withheld',
  /** The server's attachment quota is exhausted (AT-8). */
  'quota',
  /** The security key needs its PIN (spec/05 SK-6); the UI asks and calls again. */
  'pin-required',
  /** The security key refused the PIN, or it is too short or too long. */
  'pin-invalid',
  /** The device opens with the PIN of its TPM (spec/07 KS-25); the UI asks and calls again. */
  'tpm-pin-required',
  /** The TPM refused the PIN. */
  'tpm-pin',
  /** A new PIN that is too short. */
  'tpm-pin-short',
  /** No TPM. */
  'tpm-missing',
  /** The user may not use the TPM (group tss). */
  'tpm-access',
  /** Too many wrong PINs: the chip takes none for a while. */
  'tpm-locked',
  /** The TPM was cleared, or this is another one. */
  'tpm-changed',
  /** The TPM cannot protect a PIN (it does not lock after wrong ones, or its owner set a password). */
  'tpm-unfit',
  /** No fitting security key: none connected, a blocked PIN, no touch in time, a key without hmac-secret. */
  'security-key',
  /** The key does not fit the unlock (spec/07 KS-14c): no hmac-secret, no PIN or built-in verification, unstable output. */
  'security-key-unsuitable',
  /** The key's origin is not confirmed; a device registered as hardware-protected refuses it (KS-14d). */
  'security-key-unconfirmed',
  /** The connected key already unlocks this device (KS-9). */
  'security-key-enrolled',
  /** The last key of a device without a key store copy cannot be removed (KS-14b). */
  'security-key-last',
  /** In the Flatpak the device broker space.symbolon.Desktop.Hid is missing or does not answer (spec/27 HB-5). */
  'security-key-broker',
  /** The account has no security key to sign in with (spec/05 SK-7). */
  'no-account-key',
  /** The server does not offer what was asked for, such as links (spec/08 §7, spec/18 §7). */
  'not-offered',
  /** The address of a link is none that the server would mail to (spec/18 MC-3). */
  'mail-address',
  /** The server mails no codes, so it takes no link with an address (spec/18 MC-16). */
  'no-mail',
  /** The connected key holds none of this device's credentials: it does not unlock this device (KS-10). */
  'security-key-unknown',
  /** Another security-key ceremony of this app is running. */
  'security-key-busy',
  /**
   * What the call worked on changed meanwhile: the device record during a key unlock (KS-10), an agent request on the
   * mobile surface (spec/23 AG-10). Nothing was done; trying again works on the current state.
   */
  'changed',
  /** A new vault or contact cannot have this name: another one has it, or it is not allowed. */
  'name-taken',
  /** The server shows another key for a contact than the pinned one (spec/02 PN-3). Nothing was done. */
  'key-changed',
  /** The server uses another passkey RP ID than the one given for the account (spec/02 RI-8). */
  'rp-mismatch',
  /** A log entry uses a format version this build does not know (spec/03 EV-2): only an update reads it. */
  'update',
  /**
   * The server refused a new account set up with keys (invite and sign-in, spec/05 §1.1 step 6); the setup never
   * reached it and may be discarded (AccountBackend.cancelSetup).
   */
  'setup-refused',
  /**
   * The server refused the pairing request: no device of the account opened a pairing window (spec/05 PR-11). Start
   * "add device" on an existing device first.
   */
  'account-open',
  'no-pairing-window',
  /**
   * The client state of this device is gone (spec/07 CS-23): the unlock changed nothing. A restored copy counts as
   * before; AccountBackend.startNewState gives it up after the user's yes.
   */
  'state-missing',
  /** Another process changed the client state (spec/07 CS-4a). Nothing was done; the call works again. */
  'state-changed',
  /** The storage quota of the vault or the account at the server is used up. */
  'storage-full',
  /**
   * The server acknowledged a change and then did not serve it (spec/04 SY-9). The change is not in effect: whoever was
   * to lose access may still have it.
   */
  'not-stored',
  /** The server runs another generation of the transparency log, which the user has not confirmed (spec/20 CL-1). */
  'tree-generation',
  /**
   * Another member's device kept changing the vault (spec/05 RV-9). Whoever was to be removed can no longer write at the
   * server, but is still a member.
   */
  'contested',
  /** The item changes that the server serves for the vault do not validate (spec/04 HD-12); otherwise as contested. */
  'broken-heads',
  /** The account may not write in the vault any more. Nothing was saved; the editor offers `saveToPersonal`. */
  'write-lost',
  /** The new vault key after a removal has not arrived yet. Nothing was saved; try again. */
  'key-pending',
  /** An AI agent is not restored, but set up again (spec/23 AG-5). */
  'agent-restore',
  /** Other devices changed the vault during every attempt. Nothing was saved; try again. */
  'vault-busy',
  /** The policy of the vault's org allows no copies into another vault (`saveToPersonal`). */
  'no-copies',
  /**
   * The server took the change, but this device has not read it back yet: it is saved. The editor closes and nothing
   * offers to save it again.
   */
  'saved-unread',
  /** The changes of the vault contradict its log (spec/04 HD-11): the app shows its items, but gives them to nothing else. */
  'vault-stopped',
  /** After the change an org had fewer owners and admins than have to approve one, or no owner (spec/03 OL-2). */
  'too-few-admins',
  /** The org requires a login at its identity provider first (spec/24 IP-8a). */
  'idp-login',
  /** This device holds no copy of its version that reaches back to where the server's parts from it (ForksBackend). */
  'no-copy',
  'unknown',
] as const;
export type BackendErrorCode = (typeof ERROR_CODES)[number];

/** The only error type a VaultBackend rejects with. The message is for developers and never shown. */
export class BackendError extends Error {
  readonly code: BackendErrorCode;

  constructor(code: BackendErrorCode, message: string = code) {
    super(message);
    this.name = 'BackendError';
    this.code = code;
  }
}

/** Maps any rejection to an error code; foreign errors become "unknown" so their messages are never shown. */
export function errorCode(error: unknown): BackendErrorCode {
  if (error instanceof BackendError) {
    return error.code;
  }
  return 'unknown';
}
