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
 * - Errors are `BackendError`s with a code; their message is never shown and must not contain secrets.
 * - All strings are display data. The UI renders them as text, never as HTML, CSS or URLs to load.
 */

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
  /** Number of open security alerts (badge on "Sicherheit"). */
  securityAttention: number;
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
  | { kind: 'vault'; vaultId: string };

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
  /** ISO 8601 timestamp or null. */
  lastUsed: string | null;
}

export interface AttachmentView {
  id: string;
  name: string;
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
  /** ISO 8601 timestamp. */
  at: string;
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
  attachments: AttachmentView[];
  favorite: boolean;
  sharing: SharingState;
  versions: number;
  lastModified: Modification;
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
  /** Base32 TOTP secret. undefined keeps the stored secret (or none). */
  totpSecret: string | undefined;
}

export type SecurityProblem = 'exposed' | 'reused' | 'weak';

export interface SecurityFinding {
  itemId: string;
  title: string;
  problem: SecurityProblem;
}

export type AlertKind = 'new-passkey' | 'new-device';

export interface SecurityAlert {
  id: string;
  kind: AlertKind;
  /** Name of the passkey or device. */
  name: string;
  at: string;
}

export type DeviceKind = 'desktop' | 'phone' | 'security-key' | 'synced-passkey';
export type KeyStorage = 'tpm' | 'secure-enclave' | 'strongbox' | 'prf-device-bound' | 'prf-synced' | 'software';

export interface DeviceView {
  id: string;
  name: string;
  kind: DeviceKind;
  keyStorage: KeyStorage;
  current: boolean;
  /** ISO 8601 timestamp of the last activity, or null. */
  lastSeen: string | null;
  status: 'active' | 'review';
}

export type EventKind = 'passkey-added' | 'device-paired' | 'identity-verified' | 'group-joined' | 'device-removed';

export interface SecurityEvent {
  id: string;
  kind: EventKind;
  subject: string;
  at: string;
  isNew: boolean;
}

export interface SecurityReport {
  exposed: number;
  reused: number;
  weak: number;
  passkeyCapable: number;
  recoveryCodes: { remaining: number; total: number };
  alerts: SecurityAlert[];
  findings: SecurityFinding[];
  devices: DeviceView[];
  events: SecurityEvent[];
}

export type AlertDecision = 'confirm' | 'reject';

export interface VaultBackend {
  getAppInfo(): Promise<AppInfo>;
  getLockState(): Promise<LockState>;
  /** Unlocks with the platform method (biometrics, security key). Rejects with "cancelled" or "unlock-failed". */
  unlock(): Promise<void>;
  lock(): Promise<void>;
  /** Called on every lock state change, including auto-lock by the backend. Returns an unsubscribe function. */
  onLockChange(listener: (state: LockState) => void): () => void;

  getOverview(): Promise<Overview>;
  listItems(query: ListQuery): Promise<ItemSummary[]>;
  getItem(itemId: string): Promise<ItemDetail>;
  revealField(itemId: string, fieldId: string): Promise<string>;
  copyField(itemId: string, fieldId: string): Promise<CopyResult>;
  getTotpCode(itemId: string): Promise<TotpCode>;
  copyTotpCode(itemId: string): Promise<CopyResult>;
  openUrl(itemId: string, urlIndex: number): Promise<void>;
  setFavorite(itemId: string, favorite: boolean): Promise<void>;

  generatePassword(): Promise<string>;
  createItem(vaultId: string, draft: ItemDraft): Promise<string>;
  updateItem(itemId: string, draft: ItemDraft): Promise<void>;

  getSecurityReport(): Promise<SecurityReport>;
  resolveAlert(alertId: string, decision: AlertDecision): Promise<void>;
}

export type BackendErrorCode =
  | 'locked'
  | 'not-found'
  | 'integrity'
  | 'invalid'
  | 'unavailable'
  | 'cancelled'
  | 'unlock-failed'
  | 'unknown';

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
