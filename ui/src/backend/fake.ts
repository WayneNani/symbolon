import { FakeAccount } from './fake-account';
import { FakeBrowser } from './fake-browser';
import { FakeAutoType } from './fake-autotype';
import { FakeIcons } from './fake-icons';
import type { AutoTypeReason } from './autotype-types';
import { FakeTPM } from './fake-tpm';
import { FakeSsh } from './fake-ssh';
import { FakeAgents, sampleAgents } from './fake-agents';
import type { AgentApproval } from './agent-types';
import { FakeAdmin, sampleOrgs } from './fake-admin';
import { FakeLinks } from './fake-links';
import { FakeSecurityKey } from './fake-securitykey';
import { FakeSettings } from './fake-settings';
import { FakeSharing } from './fake-sharing';
import { FakeTransfer } from './fake-transfer';
import { FakeTransparency } from './fake-transparency';
import { FakeImport } from './fake-import';
import type { WaitingVault } from './consent-types';
import { FakeConsent, sampleWaiting } from './fake-consent';
import { FakeContacts, sampleContacts } from './fake-contacts';
import { FakeExport } from './fake-export';
import { FakeEmergency } from './fake-emergency';
import { samePlace } from '../lib/suggest';
import { FakeForks } from './fake-forks';
import { FakeIdP } from './fake-idp';
import { changedPaths, diffSnapshots, type FullDiffEntry, type Snapshot } from './fake-history';
import { isConcealedKind } from './schema';
import type { IconSettings } from './icon-types';
import { sampleData, type FakeData, type FakeItem } from './sample';
import {
  BackendError,
  OPAQUE_PATHS,
  type AlertDecision,
  type AppInfo,
  type AttachmentView,
  type BackendErrorCode,
  type BrokenChain,
  type CopyResult,
  type DiffEntry,
  type FieldView,
  type ItemDetail,
  type ItemHistory,
  type ItemDraft,
  type ItemSummary,
  type KeyStoreKind,
  type ListQuery,
  type LockState,
  type Overview,
  type PairingCode,
  type PairingRequest,
  type QRCode,
  type SecurityAlert,
  type SetupKind,
  type SetupState,
  type SyncStatus,
  type SecurityCategory,
  type SecurityFinding,
  type SecurityReport,
  type SignInPlace,
  type TotpCode,
  type TrashedItem,
  type TPMStatus,
  type VaultBackend,
  type VersionChange,
} from './types';

export interface FakeOptions {
  locked?: boolean;
  info?: Partial<AppInfo>;
  /** Clock in milliseconds since the epoch (tests pass a fixed one). */
  now?: () => number;
  data?: FakeData;
  clipboardSeconds?: number;
  /** Setup state of the installation (default "ready"). */
  setup?: SetupKind;
  /** Key store; null means none (setup refused). Default "secret-service". */
  keyStore?: KeyStoreKind | null;
  /** Sync status reported before the first syncNow. */
  sync?: Partial<SyncStatus>;
  /** The SSH agent (SshAgentBackend); false leaves it out like a host without it. Default true. */
  ssh?: boolean;
  /** Org administration (AdminBackend); false leaves it out like a host without it. Default true. */
  admin?: boolean;
  /** The browser extension's channel (BrowserBackend); false leaves it out. Default true. */
  browser?: boolean;
  /**
   * Website icons (IconBackend); false leaves them out. Default true with icons switched off (spec/19 IC-5); the
   * settings start the fake with that icon setting.
   */
  icons?: boolean | IconSettings;
  /** Request links and share links (LinksBackend); false leaves them out. Default true. */
  links?: boolean;
  /** Device-local settings (SettingsBackend); false leaves them out. Default true. */
  settings?: boolean;
  /**
   * The security-key unlock (SecurityKeyBackend, spec/07 KS-9): "available" (no key enrolled yet), "enrolled" (one
   * key, the key store keeps its copy) or the number of keys, whether the key store keeps its copy (KS-11) and how
   * many of the first keys are passkey authorities already (KS-13); default absent, like a host without security keys.
   */
  securityKey?:
    | 'available'
    | 'enrolled'
    | { keys: number; keyStoreCopy?: boolean; authorities?: number };
  /** The TPM as the key store (TPMBackend, spec/07 KS-25): what differs from a fitting chip; default absent. */
  tpm?: Partial<TPMStatus>;
  /** Agent approvals (AgentBackend, spec/23 §5): the open requests; false leaves it out. Default none open. */
  agents?: AgentApproval[] | false;
  /** Auto-Type (AutoTypeBackend, spec/25), switched off; false leaves it out, a reason makes it unavailable. Default true. */
  autoType?: boolean | AutoTypeReason;
  /** Account maintenance (AccountBackend); false leaves it out. Default true. */
  account?: boolean;
  /** The transparency log (TransparencyBackend); false leaves it out. Default true. */
  transparency?: boolean;
  /** The import dialog (ImportBackend); false leaves it out. Default true with SAMPLE_IMPORT as the next file. */
  importer?: boolean;
  /** Contacts and their safety numbers (ContactsBackend); false leaves them out. Default true with samples. */
  contacts?: boolean;
  /** Vaults and sharing (SharingBackend); false leaves it out. Default true with samples. */
  sharing?: boolean;
  /** Vaults that wait for the acceptance of their owner (ConsentBackend); false leaves them out. Default none; the preview shows one. */
  consent?: boolean | WaitingVault[];
  /** The IdP login (IdPBackend); false leaves it out. Default true with one org that requires a login. */
  idp?: boolean;
  /** Exports (ExportBackend); false leaves them out. Default true. */
  exporter?: boolean;
  /** Emergency access (EmergencyBackend); false leaves it out. Default true with samples. */
  emergency?: boolean;
  /** A server that shows another version (ForksBackend); false leaves it out. Default true. */
  forks?: boolean;
}

/** The pairing code the fake hands out (the format of spec 05 §3, no real code). */
export const FAKE_PAIRING_CODE = 'KX4P-7RTM-W2QA-9HCD-3VEB-L6';

type Method = keyof VaultBackend;

const TOTP_PERIOD = 30;
/** Trashed items are purged 30 days after the move (spec 04 TR-3). */
const RETENTION_MS = 30 * 86_400_000;
/** Whether an item's health is a problem (exposed, reused or weak; spec/10 HE-34). */
function problem(h: FakeItem['health']): boolean {
  return h.exposed !== undefined || h.reused !== undefined || h.weakBits !== undefined;
}

const words = ['Kiefer', 'Regal', 'Fluss', 'Anker', 'Wolke', 'Laterne', 'Kompass', 'Moos'];

/**
 * In-memory VaultBackend for tests and the dev preview. It follows the contract in types.ts (no concealed values in
 * lists or details, rejections are BackendErrors) but has no cryptography: TOTP codes and generated passwords are
 * deterministic placeholders. Never use it with real data.
 */
export class FakeBackend implements VaultBackend {
  /** Every copy request, for tests and the preview (the fake has no clipboard). */
  readonly copied: { itemId: string; fieldId: string }[] = [];
  /** Every openUrl request. */
  readonly opened: { itemId: string; urlIndex: number }[] = [];
  /** Every attachment written to disk by saveAttachment. */
  readonly saved: { itemId: string; attachmentId: string }[] = [];
  /** Test hook: the next file dialogs are cancelled by the "user" (addAttachment null, saveAttachment false). */
  cancelDialogs = false;
  /** The SSH agent with no key loaded (spec/09), unless the options leave it out. */
  readonly ssh: FakeSsh | undefined;
  /** Org administration with sample orgs (spec/13 §4), unless the options leave it out. */
  readonly admin: FakeAdmin | undefined;
  /** The browser extension's channel, unless the options leave it out. */
  readonly browser: FakeBrowser | undefined;
  /** Website icons (spec/19), off unless the options switch them on; generated icons, no network. */
  readonly icons: FakeIcons | undefined;
  /** Request links and share links with samples, unless the options leave them out. */
  readonly links: FakeLinks | undefined;
  /** Device-local settings, unless the options leave them out. */
  readonly settings: FakeSettings | undefined;
  /** The security-key unlock, when the options ask for it. */
  readonly securityKey: FakeSecurityKey | undefined;
  readonly tpm: FakeTPM | undefined;
  /** Agent approvals, unless the options leave them out. */
  readonly agents: FakeAgents | undefined;
  /** Auto-Type, off, unless the options leave it out. */
  readonly autoType: FakeAutoType | undefined;
  /** Account maintenance, unless the options leave it out. */
  readonly account: FakeAccount | undefined;
  /** The transparency log, unless the options leave it out. */
  readonly transparency: FakeTransparency | undefined;
  /** The import dialog, unless the options leave it out. */
  readonly importer: FakeImport | undefined;
  /** Contacts with sample safety numbers, unless the options leave them out. */
  readonly contacts: FakeContacts | undefined;
  /** Vaults and sharing with samples, unless the options leave it out. */
  readonly sharing: FakeSharing | undefined;
  private readonly transfer = new FakeTransfer({
    call: (method, run) => this.call(method, true, run),
    live: () => this.live(),
    vaults: () => this.data.vaults,
    audience: (vaultId) => this.sharing?.audience(vaultId) ?? { owner: '', ofOrg: false, readers: [], machines: 0 },
    trash: (item) => {
      item.trashedAt = this.now();
      this.record(item, 'trashed');
    },
    copy: (item, vaultId) => {
      const id = `${item.detail.id}-${vaultId}`;
      this.data.items.push({ ...structuredClone(item), detail: { ...structuredClone(item.detail), id, vaultId } });
    },
  });
  /** Vaults that wait for the acceptance of their owner, unless the options leave them out. */
  readonly consent: FakeConsent | undefined;
  /** The IdP login, unless the options leave it out. */
  readonly idp: FakeIdP | undefined;
  readonly emergency: FakeEmergency | undefined;
  /** A server that shows another version, with samples, unless the options leave it out. */
  readonly forks: FakeForks | undefined;
  readonly exporter: FakeExport | undefined;

  /** Test hook: the client state of the locked device is gone (spec/07 CS-23). */
  stateMissing = false;

  private state: LockState;
  private readonly info: AppInfo;
  private readonly now: () => number;
  private readonly data: FakeData;
  private readonly clipboardSeconds: number;
  private readonly listeners = new Set<(state: LockState) => void>();
  private readonly syncListeners = new Set<(failure: BackendErrorCode | null) => void>();
  private readonly brokenListeners = new Set<() => void>();
  private broken: BrokenChain | null = null;
  /** The answers to the questions of askBroken, in order. */
  readonly brokenAnswers: boolean[] = [];
  private readonly failures = new Map<Method, BackendErrorCode>();
  private counter = 0;
  private attachmentCounter = 0;
  private setupKind: SetupKind;
  private keyStore: KeyStoreKind | null;
  private sync: SyncStatus;
  private pairingWait: { resolve: () => void; reject: (error: BackendError) => void } | null = null;

  constructor(options: FakeOptions = {}) {
    this.now = options.now ?? Date.now;
    this.state = options.locked === false ? 'unlocked' : 'locked';
    this.info = { platform: 'linux', unlockMethod: 'polkit', preview: true, ...options.info };
    this.data = options.data ?? sampleData(this.now());
    this.clipboardSeconds = options.clipboardSeconds ?? 30;
    this.setupKind = options.setup ?? 'ready';
    this.keyStore = options.keyStore === undefined ? 'secret-service' : options.keyStore;
    this.ssh =
      options.ssh === false
        ? undefined
        : new FakeSsh({
            locked: () => this.state === 'locked',
            item: (itemId) => this.live().find((item) => item.detail.id === itemId)?.detail,
            add: (vaultId, title, value) => {
              const fields = [{ id: null, kind: 'ssh-public-key', label: null, value } as const];
              return this.addItem(vaultId, { type: 'ssh-key', title, urls: [], fields, notes: '', tags: [], signIn: [], totpSecret: undefined });
            },
            onLockChange: (listener) => this.onLockChange(listener),
            now: this.now,
            clipboardSeconds: this.clipboardSeconds,
          });
    this.admin = options.admin === false ? undefined : new FakeAdmin(sampleOrgs(this.now()), () => this.state === 'locked');
    this.browser = options.browser === false ? undefined : new FakeBrowser(this.now);
    this.icons =
      options.icons === false
        ? undefined
        : new FakeIcons(
            () => this.live().map((item) => item.detail),
            typeof options.icons === 'object' ? options.icons : undefined,
          );
    this.agents = options.agents === false ? undefined : new FakeAgents([...(options.agents ?? [])], () => this.state === 'locked', sampleAgents(this.now()));
    this.securityKey =
      options.securityKey === undefined
        ? undefined
        : new FakeSecurityKey(
            typeof options.securityKey === 'object'
              ? { ...options.securityKey, keyStoreCopy: options.securityKey.keyStoreCopy ?? true }
              : { keys: options.securityKey === 'enrolled' ? 1 : 0, keyStoreCopy: true },
            () => this.state === 'locked',
            () => {
              this.setState('unlocked');
            },
            {
              logins: () =>
                this.live()
                  .filter((i) => i.detail.type === 'login' && this.vaultWritable(i.detail.vaultId))
                  .map((i) => ({ detail: i.detail, summary: summary(i) })),
              set: (itemId, way, present) => {
                const item = this.writable(itemId);
                const rest = item.detail.signIn.filter((w) => w.kind !== way.kind || w.where !== way.where);
                item.detail = { ...item.detail, signIn: present ? [...rest, way] : rest };
                this.record(item, 'changed');
              },
            },
          );
    this.tpm =
      options.tpm === undefined
        ? undefined
        : new FakeTPM({ available: true, problem: null, minPin: 6, limited: true, attemptsLeft: 31, ...options.tpm }, () => {
            this.setState('unlocked');
          });
    this.autoType =
      options.autoType === false
        ? undefined
        : new FakeAutoType(
            () => this.state === 'locked',
            (itemId) => this.live().some((item) => item.detail.id === itemId),
            typeof options.autoType === 'string' ? options.autoType : '',
          );
    this.settings =
      options.settings === false
        ? undefined
        : new FakeSettings(
            () => this.state === 'locked',
            () => this.data.security.devices,
            (deviceId) => {
              this.data.security.devices = this.data.security.devices.filter((d) => d.id !== deviceId);
            },
            (name) => {
              const device = { registered: '', kind: 'device', keyStorage: 'hardware', current: false, lastSeen: null, status: 'active' } as const;
              this.data.security.devices = [...this.data.security.devices, { ...device, id: 'd-new', name }];
            },
          );
    this.account =
      options.account === false
        ? undefined
        : new FakeAccount({
            keys: this.securityKey,
            keyStore: () => this.keyStore !== null,
            tpm: this.tpm !== undefined,
            protect: (pin) => {
              this.protect(pin);
            },
            pairing: () => {
              this.setupKind = 'pairing';
              return FAKE_PAIRING_CODE;
            },
            stored: () => {
              this.setupKind = 'ready';
              this.setState('locked');
            },
            discarded: () => {
              this.setupKind = 'new';
            },
            locked: () => this.state === 'locked',
            isNew: () => this.setupKind === 'new',
            joined: (confirmed) => {
              this.setupKind = 'ready';
              this.sync = { ...this.sync, device: confirmed ? 'confirmed' : 'unconfirmed' };
              this.setState('unlocked');
            },
            newState: () => {
              if (!this.stateMissing) {
                return false;
              }
              this.stateMissing = false;
              this.sync = { ...this.sync, device: 'unconfirmed' };
              return true;
            },
            confirmed: () => {
              this.sync = { ...this.sync, device: 'confirmed' };
            },
            deleted: () => {
              this.setupKind = 'new';
              this.setState('locked');
            },
            recovery: this.data.security.recoveryCodes,
          });
    this.transparency = options.transparency === false ? undefined : new FakeTransparency(() => this.state === 'locked', this.now());
    this.contacts =
      options.contacts === false ? undefined : new FakeContacts(sampleContacts(this.now()), () => this.state === 'locked', this.now);
    this.sharing =
      options.sharing === false
        ? undefined
        : new FakeSharing({
            locked: () => this.state === 'locked',
            now: this.now,
            vaults: () => this.data.vaults,
            contacts: () => this.contacts?.peek() ?? [],
            items: (vaultId) => this.live().filter((i) => i.detail.vaultId === vaultId).map(summary),
            alerts: () => this.data.security.alerts,
            settle: (of) => {
              this.data.security.alerts = this.data.security.alerts.filter((a) => !of(a));
            },
          });
    const waiting = options.consent === true ? sampleWaiting() : options.consent;
    this.consent = waiting === false ? undefined : new FakeConsent(waiting ?? [], () => this.state === 'locked');
    this.idp = options.idp === false ? undefined : new FakeIdP(() => this.state === 'locked', this.now);
    this.exporter = options.exporter === false ? undefined : new FakeExport();
    this.forks =
      options.forks === false
        ? undefined
        : new FakeForks(
            () => this.state === 'locked',
            (alertId) => {
              this.data.security.alerts = this.data.security.alerts.filter((a) => a.id !== alertId);
            },
            this.now(),
          );
    this.emergency =
      options.emergency === false
        ? undefined
        : new FakeEmergency({
            locked: () => this.state === 'locked',
            lock: () => {
              this.setState('locked');
            },
            now: this.now,
            contacts: () => this.contacts?.peek() ?? [],
          });
    this.importer =
      options.importer === false
        ? undefined
        : new FakeImport({
            locked: () => this.state === 'locked',
            vaults: () => this.data.vaults,
            titles: (vaultId) => this.live().filter((i) => i.detail.vaultId === vaultId).map((i) => i.detail.title),
            add: (vaultId, titles) => {
              for (const title of titles) {
                this.addItem(vaultId, { type: 'note', title, urls: [], fields: [], notes: '', tags: [], signIn: [], totpSecret: undefined });
              }
            },
          });
    this.links =
      options.links === false
        ? undefined
        : new FakeLinks(
            () => this.state === 'locked',
            this.now,
            (vaultId) => this.data.vaults.find((v) => v.id === vaultId)?.name ?? null,
          );
    this.sync = {
      state: 'ok',
      lastSync: new Date(this.now() - 120_000).toISOString(),
      problem: null,
      device: 'confirmed',
      failedVaults: [],
      maintenancePending: false,
      localCopy: false,
      ...options.sync,
    };
  }

  /** Test hook: the other device accepts the pairing; a running awaitPairing resolves. */
  approvePairing(): void {
    const wait = this.pairingWait;
    if (wait === null) {
      throw new Error('no pairing waits');
    }
    this.pairingWait = null;
    this.account?.pairingEnded(true);
    this.setupKind = 'ready';
    this.setState('unlocked');
    wait.resolve();
  }

  getSetup(): Promise<SetupState> {
    return this.call('getSetup', false, () => ({
      kind: this.setupKind,
      keyStore: this.keyStore,
      code: this.setupKind === 'pairing' ? FAKE_PAIRING_CODE : null,
      accounts: this.emergency?.accounts ?? [],
    }));
  }

  /** Keeps the key of a new device in the TPM if the user gave a PIN. */
  private protect(pin: string | undefined): void {
    if (pin !== undefined) {
      this.tpm?.protect(pin);
      this.keyStore = 'tpm2';
    }
  }

  pairingQR(): Promise<QRCode> {
    return this.call('pairingQR', false, () => ({ size: 9, path: 'M4 4h1v1h-1z' })); // one module, no code to scan
  }
  startPairing(request: PairingRequest): Promise<PairingCode> {
    return this.call('startPairing', false, () => {
      if (this.keyStore === null && request.tpmPin === undefined) {
        throw new BackendError('unavailable');
      }
      const complete = request.handle.trim() !== '' && request.deviceName.trim() !== '';
      if (!complete || !request.server.startsWith('https://') || this.setupKind !== 'new') {
        throw new BackendError('invalid');
      }
      this.protect(request.tpmPin);
      this.setupKind = 'pairing';
      return { code: FAKE_PAIRING_CODE };
    });
  }

  awaitPairing(): Promise<void> {
    return this.call('awaitPairing', false, () => {
      if (this.setupKind !== 'pairing' || this.pairingWait !== null) {
        throw new BackendError('invalid');
      }
      return new Promise<void>((resolve, reject) => {
        this.pairingWait = { resolve, reject };
      });
    });
  }

  cancelPairing(): Promise<void> {
    return this.call('cancelPairing', false, () => {
      if (this.setupKind === 'pairing') {
        this.setupKind = 'new';
      }
      this.account?.pairingEnded(false);
      this.pairingWait?.reject(new BackendError('cancelled'));
      this.pairingWait = null;
    });
  }

  getSyncStatus(): Promise<SyncStatus> {
    return this.call('getSyncStatus', true, () => ({ ...this.sync }));
  }

  syncNow(): Promise<SyncStatus> {
    return this.call('syncNow', true, () => {
      this.sync = { ...this.sync, state: 'ok', problem: null, lastSync: new Date(this.now()).toISOString() };
      return { ...this.sync };
    });
  }

  /** Makes every later call of `method` reject with `code` (null clears it). */
  setFailure(method: Method, code: BackendErrorCode | null): void {
    if (code === null) {
      this.failures.delete(method);
      return;
    }
    this.failures.set(method, code);
  }

  getAppInfo(): Promise<AppInfo> {
    return this.call('getAppInfo', false, () => ({ ...this.info }));
  }

  getLockState(): Promise<LockState> {
    return this.call('getLockState', false, () => this.state);
  }

  unlock(): Promise<void> {
    return this.call('unlock', false, () => {
      if (this.stateMissing) {
        throw new BackendError('state-missing');
      }
      this.setState('unlocked');
    });
  }

  lock(): Promise<void> {
    return this.call('lock', false, () => {
      this.setState('locked');
    });
  }

  onLockChange(listener: (state: LockState) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  onSynced(listener: (failure: BackendErrorCode | null) => void): () => void {
    this.syncListeners.add(listener);
    return () => {
      this.syncListeners.delete(listener);
    };
  }

  /** Ends the first sync after the unlock (the option sync.state "syncing"); a failure locks the app again. */
  endFirstSync(failure: BackendErrorCode | null): void {
    this.sync = { ...this.sync, state: 'ok' };
    if (failure !== null) {
      this.setState('locked');
    }
    for (const listener of this.syncListeners) {
      listener(failure);
    }
  }

  getOverview(): Promise<Overview> {
    return this.call('getOverview', true, () => {
      const live = this.live();
      return {
        vaults: this.data.vaults.map((vault) => ({
          ...vault,
          itemCount: live.filter((item) => item.detail.vaultId === vault.id).length,
        })),
        allCount: live.length,
        favoriteCount: live.filter((item) => item.detail.favorite).length,
        securityAttention: live.filter((item) => problem(item.health)).length,
        trashCount: this.data.items.length - live.length,
        alerts: this.data.security.alerts.length,
        alarm: this.data.security.alerts.some((alert) => alert.severity === 'alarm'),
        ...(this.consent?.counts() ?? { waiting: 0, moreWaiting: false }),
        tags: countTags(live),
        places: signInPlaces(live).map(({ name }) => name),
      };
    });
  }

  listItems(query: ListQuery): Promise<ItemSummary[]> {
    return this.call('listItems', true, () => {
      const text = query.text.trim().toLocaleLowerCase('de');
      const items = this.live().filter((item) => inScope(item, query) && matchesFilter(item, query) && matches(item, text));
      const sorted =
        query.scope.kind === 'recent'
          ? items.sort((a, b) => b.lastUsed - a.lastUsed)
          : items.sort((a, b) => a.detail.title.localeCompare(b.detail.title, 'de'));
      return sorted.map(summary);
    });
  }

  getItem(itemId: string): Promise<ItemDetail> {
    return this.call('getItem', true, () => structuredClone(this.find(itemId).detail));
  }

  revealField(itemId: string, fieldId: string): Promise<string> {
    return this.call('revealField', true, () => this.secret(itemId, fieldId));
  }

  copyField(itemId: string, fieldId: string): Promise<CopyResult> {
    return this.call('copyField', true, () => {
      const item = this.find(itemId);
      const field = item.detail.fields.find((f) => f.id === fieldId);
      if (field === undefined) {
        throw new BackendError('not-found');
      }
      this.copied.push({ itemId, fieldId });
      item.lastUsed = this.now();
      return { clearsAfterSeconds: this.clipboardSeconds };
    });
  }

  getTotpCode(itemId: string): Promise<TotpCode> {
    return this.call('getTotpCode', true, () => this.totp(itemId));
  }

  copyTotpCode(itemId: string): Promise<CopyResult> {
    return this.call('copyTotpCode', true, () => {
      this.totp(itemId);
      this.copied.push({ itemId, fieldId: 'totp' });
      return { clearsAfterSeconds: this.clipboardSeconds };
    });
  }

  openUrl(itemId: string, urlIndex: number): Promise<void> {
    return this.call('openUrl', true, () => {
      if (this.find(itemId).detail.urls[urlIndex] === undefined) {
        throw new BackendError('not-found');
      }
      this.opened.push({ itemId, urlIndex });
    });
  }

  setFavorites(itemIds: string[], favorite: boolean): Promise<void> {
    return this.call('setFavorites', true, () => {
      for (const id of itemIds) {
        this.find(id).detail.favorite = favorite;
      }
    });
  }

  generatePassword(): Promise<string> {
    return this.call('generatePassword', true, () => {
      this.counter += 1;
      const n = this.counter;
      return `${pick(n)}-${pick(n + 3)}-${pick(n + 5)}-${(n * 37) % 100}`;
    });
  }

  createItem(vaultId: string, draft: ItemDraft): Promise<string> {
    return this.call('createItem', true, () => this.addItem(vaultId, draft));
  }

  /** Creates an item (createItem and the import). */
  private addItem(vaultId: string, draft: ItemDraft): string {
    {
      const vault = this.data.vaults.find((v) => v.id === vaultId);
      if (vault?.writable !== true) {
        throw new BackendError('invalid', 'vault not writable');
      }
      validate(draft, false);
      this.counter += 1;
      const id = `item-${this.counter}`;
      const item: FakeItem = {
        subtitle: draft.urls[0] ?? '',
        badges: [],
        secrets: {},
        totpSecret: null,
        lastUsed: 0,
        trashedAt: null,
        history: [],
        withheld: 0,
        health: {},
        detail: {
          id,
          vaultId,
          type: draft.type,
          title: '',
          urls: [],
          fields: [],
          notes: null,
          tags: [],
          signIn: [],
          totp: null,
          passkey: null,
          attachments: [],
          favorite: false,
          sharing: { kind: 'private' },
          versions: 0,
          lastModified: { by: 'Alex', device: 'Laptop', at: '' },
        },
      };
      this.apply(item, draft);
      this.record(item, 'created');
      this.data.items.push(item);
      return id;
    }
  }

  updateItem(itemId: string, draft: ItemDraft): Promise<void> {
    return this.call('updateItem', true, () => {
      const item = this.find(itemId);
      validate(draft, item.totpSecret !== null);
      this.apply(item, draft);
      this.record(item, 'changed');
    });
  }

  saveToPersonal(itemId: string | null, draft: ItemDraft): Promise<string> {
    return this.call('saveToPersonal', true, () => {
      const from = itemId === null ? null : this.find(itemId);
      const fields = draft.fields.map((f) => ({ ...f, id: null, value: f.value ?? from?.secrets[f.id ?? ''] }));
      return this.addItem('private', { ...draft, fields, totpSecret: draft.totpSecret ?? from?.totpSecret ?? undefined });
    });
  }

  addAttachment(itemId: string): Promise<AttachmentView | null> {
    return this.call('addAttachment', true, () => {
      const item = this.writable(itemId);
      if (item.detail.type === null || item.detail.type === 'totp') {
        throw new BackendError('invalid', 'item type has no attachments');
      }
      if (this.cancelDialogs) {
        return null;
      }
      this.attachmentCounter += 1;
      const n = this.attachmentCounter;
      const attachment: AttachmentView = {
        id: `${itemId}-att${n}`,
        name: `dokument-${n}.pdf`,
        mediaType: 'application/pdf',
        size: n * 150_000,
      };
      item.detail.attachments = [...item.detail.attachments, attachment];
      this.record(item, 'changed');
      return { ...attachment };
    });
  }

  saveAttachment(itemId: string, attachmentId: string): Promise<boolean> {
    return this.call('saveAttachment', true, () => {
      this.attachment(this.find(itemId), attachmentId);
      if (this.cancelDialogs) {
        return false;
      }
      this.saved.push({ itemId, attachmentId });
      return true;
    });
  }

  removeAttachment(itemId: string, attachmentId: string): Promise<void> {
    return this.call('removeAttachment', true, () => {
      const item = this.writable(itemId);
      const attachment = this.attachment(item, attachmentId);
      item.detail.attachments = item.detail.attachments.filter((a) => a !== attachment);
      this.record(item, 'changed');
    });
  }

  removePasskey(itemId: string): Promise<void> {
    return this.call('removePasskey', true, () => {
      const item = this.writable(itemId);
      if (item.detail.passkey === null) {
        throw new BackendError('not-found');
      }
      item.detail.passkey = null;
      item.badges = item.badges.filter((badge) => badge !== 'passkey');
      this.record(item, 'changed');
    });
  }

  listTrash(): Promise<TrashedItem[]> {
    return this.call('listTrash', true, () =>
      this.data.items
        .flatMap(({ detail, trashedAt }) => (trashedAt === null ? [] : [{ detail, trashedAt }]))
        .sort((a, b) => b.trashedAt - a.trashedAt)
        .map(({ detail, trashedAt }) => ({
          id: detail.id,
          vaultId: detail.vaultId,
          type: detail.type,
          title: detail.title,
          trashedAt: new Date(trashedAt).toISOString(),
          purgeAt: new Date(trashedAt + RETENTION_MS).toISOString(),
          writable: this.vaultWritable(detail.vaultId),
        })),
    );
  }

  readonly planTransfer: FakeTransfer['planTransfer'] = (...args) => this.transfer.planTransfer(...args);
  readonly transferItems: FakeTransfer['transferItems'] = (...args) => this.transfer.transferItems(...args);
  readonly planTrash: FakeTransfer['planTrash'] = (...args) => this.transfer.planTrash(...args);
  readonly trashItems: FakeTransfer['trashItems'] = (...args) => this.transfer.trashItems(...args);

  restoreItem(itemId: string): Promise<void> {
    return this.call('restoreItem', true, () => {
      const item = this.trashed(itemId);
      item.trashedAt = null;
      this.record(item, 'restored');
    });
  }

  purgeItem(itemId: string): Promise<void> {
    return this.call('purgeItem', true, () => {
      const item = this.trashed(itemId);
      this.data.items = this.data.items.filter((i) => i !== item);
    });
  }

  getHistory(itemId: string): Promise<ItemHistory> {
    return this.call('getHistory', true, () => {
      const item = this.find(itemId);
      let previous: Snapshot | null = null;
      const versions = item.history.map((version) => {
        const paths = previous === null ? [] : changedPaths(previous, version.snapshot);
        previous = version.snapshot;
        return { rev: version.rev, by: version.by, change: version.change, changedPaths: paths, current: false };
      });
      const served = versions.slice(item.withheld).reverse();
      return {
        versions: served.map((version, index) => ({ ...version, current: index === 0 })),
        withheld: item.withheld > 0,
      };
    });
  }

  getDiff(itemId: string, fromRev: number, toRev: number): Promise<DiffEntry[]> {
    return this.call('getDiff', true, () =>
      this.diff(itemId, fromRev, toRev).map((entry) => (entry.secret ? { ...entry, old: null, new: null } : entry)),
    );
  }

  revealDiffValue(
    itemId: string,
    fromRev: number,
    toRev: number,
    entryId: string,
  ): Promise<{ old: string | null; new: string | null }> {
    return this.call('revealDiffValue', true, () => {
      const entry = this.diff(itemId, fromRev, toRev).find((e) => e.id === entryId);
      if (entry === undefined) {
        throw new BackendError('not-found');
      }
      if (OPAQUE_PATHS.has(entry.path)) {
        throw new BackendError('invalid', 'never revealed');
      }
      return { old: entry.old, new: entry.new };
    });
  }

  restoreVersion(itemId: string, rev: number): Promise<void> {
    return this.call('restoreVersion', true, () => {
      const item = this.writable(itemId);
      if (rev === item.history.length) {
        throw new BackendError('invalid', 'the current version');
      }
      const old = this.version(item, rev);
      this.apply(item, {
        type: old.type ?? 'note',
        title: old.title,
        urls: [...old.urls],
        fields: old.fields.map((f) => ({ id: null, kind: f.kind, label: f.label, value: f.value })),
        notes: old.notes ?? '',
        tags: [...old.tags],
        signIn: [...old.signIn],
        totpSecret: old.totp ?? undefined,
      });
      item.detail.attachments = old.attachments.map((a) => ({ ...a }));
      this.record(item, 'changed');
    });
  }

  getVersionAttachments(itemId: string, rev: number): Promise<AttachmentView[]> {
    return this.call('getVersionAttachments', true, () => this.version(this.find(itemId), rev).attachments.map((a) => ({ ...a })));
  }

  saveVersionAttachment(itemId: string, rev: number, attachmentId: string): Promise<boolean> {
    return this.call('saveVersionAttachment', true, () => {
      if (!this.version(this.find(itemId), rev).attachments.some((a) => a.id === attachmentId)) {
        throw new BackendError('not-found');
      }
      if (this.cancelDialogs) {
        return false;
      }
      this.saved.push({ itemId, attachmentId });
      return true;
    });
  }

  getSecurityReport(): Promise<SecurityReport> {
    return this.call('getSecurityReport', true, () => {
      const findings: SecurityFinding[] = [];
      let total = 0;
      for (const item of this.live()) {
        total += item.detail.fields.filter((field) => field.kind === 'password').length;
        const h = item.health;
        const add = (category: SecurityCategory, detail: number) => {
          findings.push({ itemId: item.detail.id, vaultId: item.detail.vaultId, title: item.detail.title, category, detail });
        };
        if (h.exposed !== undefined) add('exposed', h.exposed);
        if (h.reused !== undefined) add('reused', h.reused);
        if (h.weakBits !== undefined) add('weak', h.weakBits);
        if (h.oldDays !== undefined) add('old', h.oldDays);
        if (h.totpAvailable === true) add('totp-available', 0);
        if (h.passkeyAvailable === true) add('passkey-available', 0);
        if (onlyPlace(item.detail) !== null) add('one-way', 0);
        if (item.detail.signIn.some((way) => way.kind === 'phone' || way.kind === 'email')) add('weak-way', 0);
      }
      const count = (category: SecurityCategory) => findings.filter((f) => f.category === category).length;
      return structuredClone({
        exposed: count('exposed'),
        reused: count('reused'),
        weak: count('weak'),
        old: count('old'),
        totpCapable: count('totp-available'),
        passkeyCapable: count('passkey-available'),
        oneWay: count('one-way'),
        weakWay: count('weak-way'),
        breachCheck: { ...this.data.security.breachCheck, total },
        recoveryCodes: this.data.security.recoveryCodes,
        findings,
        devices: this.data.security.devices,
        events: this.data.security.events,
      });
    });
  }

  getSignInPlaces(): Promise<SignInPlace[]> {
    return this.call('getSignInPlaces', true, () => {
      return signInPlaces(this.live());
    });
  }

  getAlerts(): Promise<SecurityAlert[]> {
    return this.call('getAlerts', true, () => structuredClone(this.data.security.alerts));
  }

  /** Test hook: the transparency log finds an alarm (spec/20 TL-7); it stands in the view and the notification area. */
  raiseTransparencyAlarm(kind: 'rollback' | 'split' | 'conflict' | 'unlogged' | 'mismatch'): void {
    const at = new Date(this.now()).toISOString();
    this.transparency?.set({ alarm: { kind, at, size: 1042, other: 1000, account: '', evidence: true }, own: 'contradicted' });
    this.data.security.alerts.unshift({
      id: 'transparency-alarm',
      kind: 'transparency-alarm',
      severity: 'alarm',
      name: '',
      vault: null,
      detail: kind,
      changes: [],
      at,
      until: null,
      own: null,
      named: null,
      entries: [],
      request: null,
      decision: 'accept',
    });
  }

  resolveAlert(alertId: string, decision: AlertDecision): Promise<void> {
    return this.call('resolveAlert', true, () => {
      const security = this.data.security;
      const alert = security.alerts.find((a) => a.id === alertId);
      if (alert === undefined) {
        throw new BackendError('not-found');
      }
      if (alert.decision !== decision) {
        throw new BackendError('invalid'); // a condition, or another decision
      }
      if (decision === 'accept') {
        this.transparency?.accept();
      }
      security.alerts = security.alerts.filter((a) => a !== alert);
      const seqs = new Set(alert.changes.map((c) => String(c.seq)));
      security.events = security.events.map((e) => (seqs.has(e.id) ? { ...e, isNew: false } : e));
    });
  }

  /** Opens a question about damaged changes as a running operation does; null closes it. */
  askBroken(question: BrokenChain | null): void {
    this.broken = question;
    for (const listener of this.brokenListeners) {
      listener();
    }
  }

  getBrokenChain(): Promise<BrokenChain | null> {
    return this.call('getBrokenChain', false, () => this.broken);
  }

  answerBrokenChain(id: string, confirmed: boolean): Promise<void> {
    return this.call('answerBrokenChain', false, () => {
      if (this.broken?.id !== id) {
        throw new BackendError('not-found');
      }
      this.brokenAnswers.push(confirmed);
      this.askBroken(null);
    });
  }

  onBrokenChain(listener: () => void): () => void {
    this.brokenListeners.add(listener);
    return () => {
      this.brokenListeners.delete(listener);
    };
  }

  /** Runs `run` like an asynchronous backend call; a BackendError thrown inside becomes the rejection. */
  private call<T>(method: Method, needsUnlock: boolean, run: () => T | Promise<T>): Promise<T> {
    return new Promise<T>((resolve) => {
      const failure = this.failures.get(method);
      if (failure !== undefined) {
        throw new BackendError(failure);
      }
      if (needsUnlock && this.state === 'locked') {
        throw new BackendError('locked');
      }
      resolve(run());
    });
  }

  private setState(state: LockState): void {
    this.state = state;
    for (const listener of this.listeners) {
      listener(state);
    }
  }

  private live(): FakeItem[] {
    return this.data.items.filter((item) => item.trashedAt === null);
  }

  /** A live item; trashed items are "not-found" for everything but the trash calls. */
  private find(itemId: string): FakeItem {
    const item = this.live().find((i) => i.detail.id === itemId);
    if (item === undefined) {
      throw new BackendError('not-found');
    }
    return item;
  }

  private trashed(itemId: string): FakeItem {
    const item = this.data.items.find((i) => i.detail.id === itemId && i.trashedAt !== null);
    if (item === undefined) {
      throw new BackendError('not-found');
    }
    return this.checkWritable(item);
  }

  /** A live item in a writable vault; writes elsewhere are "invalid" (spec 04 TR-6, IT-3). */
  private writable(itemId: string): FakeItem {
    return this.checkWritable(this.find(itemId));
  }

  private checkWritable(item: FakeItem): FakeItem {
    if (!this.vaultWritable(item.detail.vaultId)) {
      throw new BackendError('invalid', 'vault not writable');
    }
    return item;
  }

  private vaultWritable(vaultId: string): boolean {
    return this.data.vaults.find((v) => v.id === vaultId)?.writable === true;
  }

  private attachment(item: FakeItem, attachmentId: string): AttachmentView {
    const attachment = item.detail.attachments.find((a) => a.id === attachmentId);
    if (attachment === undefined) {
      throw new BackendError('not-found');
    }
    return attachment;
  }

  /** Appends a version with a snapshot of the item's current plaintext. */
  private record(item: FakeItem, change: VersionChange): void {
    const detail = item.detail;
    const snapshot: Snapshot = {
      type: detail.type,
      title: detail.title,
      urls: [...detail.urls],
      fields: detail.fields.map((field) => ({
        kind: field.kind,
        label: field.label,
        value: field.value ?? item.secrets[field.id] ?? '',
      })),
      notes: detail.notes,
      tags: [...detail.tags],
      signIn: [...detail.signIn],
      totp: item.totpSecret,
      passkey: detail.passkey?.rpId ?? null,
      attachments: detail.attachments.map((a) => ({ ...a })),
      trashed: item.trashedAt !== null,
    };
    item.history.push({ rev: item.history.length + 1, by: 'Alex', change, snapshot });
    item.detail = {
      ...detail,
      versions: item.history.length,
      lastModified: { by: 'Alex', device: 'Laptop', at: new Date(this.now()).toISOString() },
    };
  }

  /** The full diff between two versions of a live item, secret values included (never returned as is). */
  private diff(itemId: string, fromRev: number, toRev: number): FullDiffEntry[] {
    const item = this.find(itemId);
    return diffSnapshots(this.version(item, fromRev), this.version(item, toRev));
  }

  private version(item: FakeItem, rev: number): Snapshot {
    const version = item.history.find((v) => v.rev === rev);
    if (version === undefined) {
      throw new BackendError('not-found');
    }
    if (rev <= item.withheld) {
      throw new BackendError('withheld');
    }
    return version.snapshot;
  }

  private secret(itemId: string, fieldId: string): string {
    const value = this.find(itemId).secrets[fieldId];
    if (value === undefined) {
      throw new BackendError('not-found');
    }
    return value;
  }

  private totp(itemId: string): TotpCode {
    const secret = this.find(itemId).totpSecret;
    if (secret === null) {
      throw new BackendError('not-found');
    }
    const window = Math.floor(this.now() / 1000 / TOTP_PERIOD);
    let code = window % 1_000_000;
    for (const char of secret) {
      code = (code * 31 + char.charCodeAt(0)) % 1_000_000;
    }
    return { code: String(code).padStart(6, '0'), period: TOTP_PERIOD, validUntil: (window + 1) * TOTP_PERIOD * 1000 };
  }

  /** Writes a validated draft into an item; concealed values move to `secrets`. */
  private apply(item: FakeItem, draft: ItemDraft): void {
    const secrets: Record<string, string> = {};
    const fields: FieldView[] = draft.fields.map((field) => {
      this.counter += 1;
      const id = field.id ?? `${item.detail.id}-n${this.counter}`;
      const concealed = isConcealedKind(field.kind);
      const value = field.value ?? item.secrets[id] ?? '';
      if (concealed) {
        secrets[id] = value;
      }
      return { id, kind: field.kind, label: field.label, concealed, value: concealed ? null : value };
    });
    item.secrets = secrets;
    item.totpSecret = draft.totpSecret ?? item.totpSecret;
    item.detail = {
      ...item.detail,
      type: draft.type,
      title: draft.title.trim(),
      urls: draft.urls,
      fields,
      notes: draft.notes === '' ? null : draft.notes,
      tags: draft.tags,
      signIn: draft.signIn,
      totp: item.totpSecret === null ? null : { issuer: draft.title.trim(), account: null },
    };
  }
}

function countTags(items: FakeItem[]): Overview['tags'] {
  const counts = new Map<string, number>();
  for (const tag of items.flatMap((item) => item.detail.tags)) {
    counts.set(tag, (counts.get(tag) ?? 0) + 1);
  }
  return [...counts].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name, 'de'));
}

/** The place that holds every way to sign in of an item (spec/10 HE-28a), else null. */
function onlyPlace({ signIn, totp, passkey }: ItemDetail): string | null {
  const [first, ...rest] = [...new Set(signIn.map((way) => way.where || way.kind))];
  return first === undefined || rest.length > 0 || totp !== null || passkey !== null ? null : first;
}

/** The places with their logins; names that differ only in case are one place, as the first login spells it. */
function signInPlaces(live: FakeItem[]): SignInPlace[] {
  const places: SignInPlace[] = [];
  for (const { detail } of [...live].sort((a, b) => a.detail.title.localeCompare(b.detail.title, 'de'))) {
    for (const { kind, where } of detail.signIn.filter((way) => way.where !== '')) {
      let place = places.find(({ name }) => samePlace(name, where));
      if (place === undefined) {
        place = { name: where, items: [] };
        places.push(place);
      }
      const entry = place.items.find(({ itemId }) => itemId === detail.id);
      if (entry === undefined) {
        place.items.push({ itemId: detail.id, title: detail.title, kinds: [kind], only: onlyPlace(detail) === where });
      } else {
        entry.kinds.push(kind);
      }
    }
  }
  return places.sort((a, b) => a.name.localeCompare(b.name, 'de'));
}

function pick(n: number): string {
  return words[n % words.length] as string;
}

/** The checks the core would do on a draft (subset): a title, and a TOTP secret for TOTP items. */
function validate(draft: ItemDraft, hasTotp: boolean): void {
  if (draft.title.trim() === '') {
    throw new BackendError('invalid', 'title required');
  }
  if (draft.type === 'totp' && draft.totpSecret === undefined && !hasTotp) {
    throw new BackendError('invalid', 'totp secret required');
  }
}

function inScope(item: FakeItem, query: ListQuery): boolean {
  switch (query.scope.kind) {
    case 'all':
      return true;
    case 'favorites':
      return item.detail.favorite;
    case 'recent':
      return item.lastUsed > 0;
    case 'vault':
      return item.detail.vaultId === query.scope.vaultId;
    case 'tag':
      return item.detail.tags.includes(query.scope.tag);
  }
}

function matchesFilter(item: FakeItem, query: ListQuery): boolean {
  switch (query.filter) {
    case 'all':
      return true;
    case 'passkey':
      return item.detail.passkey !== null;
    default:
      return item.detail.type === query.filter;
  }
}

function matches(item: FakeItem, text: string): boolean {
  const haystack = [item.detail.title, item.subtitle, ...item.detail.urls, ...item.detail.tags, ...item.detail.signIn.map((way) => way.where)].join('\n');
  return haystack.toLocaleLowerCase('de').includes(text);
}

function summary(item: FakeItem): ItemSummary {
  const copyField = item.detail.fields.find((f) => f.kind === 'password') ?? item.detail.fields.find((f) => f.concealed);
  return {
    id: item.detail.id,
    vaultId: item.detail.vaultId,
    type: item.detail.type,
    title: item.detail.title,
    subtitle: item.subtitle,
    badges: [...item.badges],
    favorite: item.detail.favorite,
    copyFieldId: copyField?.id ?? null,
  };
}
