import { isConcealedKind } from './schema';
import { sampleData, type FakeData, type FakeItem } from './sample';
import {
  BackendError,
  type AlertDecision,
  type AppInfo,
  type BackendErrorCode,
  type CopyResult,
  type FieldView,
  type ItemDetail,
  type ItemDraft,
  type ItemSummary,
  type ListQuery,
  type LockState,
  type Overview,
  type SecurityFinding,
  type SecurityReport,
  type TotpCode,
  type VaultBackend,
} from './types';

export interface FakeOptions {
  locked?: boolean;
  info?: Partial<AppInfo>;
  /** Clock in milliseconds since the epoch (tests pass a fixed one). */
  now?: () => number;
  data?: FakeData;
  clipboardSeconds?: number;
}

type Method = keyof VaultBackend;

const TOTP_PERIOD = 30;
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

  private state: LockState;
  private readonly info: AppInfo;
  private readonly now: () => number;
  private readonly data: FakeData;
  private readonly clipboardSeconds: number;
  private readonly listeners = new Set<(state: LockState) => void>();
  private readonly failures = new Map<Method, BackendErrorCode>();
  private counter = 0;

  constructor(options: FakeOptions = {}) {
    this.now = options.now ?? Date.now;
    this.state = options.locked === false ? 'unlocked' : 'locked';
    this.info = { platform: 'linux', unlockMethod: 'polkit', preview: true, ...options.info };
    this.data = options.data ?? sampleData(this.now());
    this.clipboardSeconds = options.clipboardSeconds ?? 30;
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

  getOverview(): Promise<Overview> {
    return this.call('getOverview', true, () => ({
      vaults: this.data.vaults.map((vault) => ({
        ...vault,
        itemCount: this.data.items.filter((item) => item.detail.vaultId === vault.id).length,
      })),
      allCount: this.data.items.length,
      favoriteCount: this.data.items.filter((item) => item.detail.favorite).length,
      securityAttention: this.data.security.alerts.length,
    }));
  }

  listItems(query: ListQuery): Promise<ItemSummary[]> {
    return this.call('listItems', true, () => {
      const text = query.text.trim().toLocaleLowerCase('de');
      const items = this.data.items.filter((item) => inScope(item, query) && matchesFilter(item, query) && matches(item, text));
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

  setFavorite(itemId: string, favorite: boolean): Promise<void> {
    return this.call('setFavorite', true, () => {
      this.find(itemId).detail.favorite = favorite;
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
    return this.call('createItem', true, () => {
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
        detail: {
          id,
          vaultId,
          type: draft.type,
          title: '',
          urls: [],
          fields: [],
          notes: null,
          tags: [],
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
      this.data.items.push(item);
      return id;
    });
  }

  updateItem(itemId: string, draft: ItemDraft): Promise<void> {
    return this.call('updateItem', true, () => {
      const item = this.find(itemId);
      validate(draft, item.totpSecret !== null);
      this.apply(item, draft);
    });
  }

  getSecurityReport(): Promise<SecurityReport> {
    return this.call('getSecurityReport', true, () => {
      const findings: SecurityFinding[] = [];
      for (const item of this.data.items) {
        for (const problem of ['exposed', 'reused', 'weak'] as const) {
          if (item.badges.includes(problem)) {
            findings.push({ itemId: item.detail.id, title: item.detail.title, problem });
          }
        }
      }
      const count = (problem: string) => findings.filter((f) => f.problem === problem).length;
      return structuredClone({
        exposed: count('exposed'),
        reused: count('reused'),
        weak: count('weak'),
        passkeyCapable: this.data.security.passkeyCapable,
        recoveryCodes: this.data.security.recoveryCodes,
        alerts: this.data.security.alerts,
        findings,
        devices: this.data.security.devices,
        events: this.data.security.events,
      });
    });
  }

  resolveAlert(alertId: string, decision: AlertDecision): Promise<void> {
    return this.call('resolveAlert', true, () => {
      const security = this.data.security;
      const alert = security.alerts.find((a) => a.id === alertId);
      if (alert === undefined) {
        throw new BackendError('not-found');
      }
      security.alerts = security.alerts.filter((a) => a !== alert);
      if (decision === 'reject') {
        security.devices = security.devices.filter((d) => d.name !== alert.name);
        security.events.unshift({
          id: `e-${alertId}`,
          kind: 'device-removed',
          subject: alert.name,
          at: new Date(this.now()).toISOString(),
          isNew: true,
        });
        return;
      }
      security.devices = security.devices.map((d) => (d.name === alert.name ? { ...d, status: 'active' as const } : d));
    });
  }

  /** Runs `run` like an asynchronous backend call; a BackendError thrown inside becomes the rejection. */
  private call<T>(method: Method, needsUnlock: boolean, run: () => T): Promise<T> {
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

  private find(itemId: string): FakeItem {
    const item = this.data.items.find((i) => i.detail.id === itemId);
    if (item === undefined) {
      throw new BackendError('not-found');
    }
    return item;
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
      totp: item.totpSecret === null ? null : { issuer: draft.title.trim(), account: null },
      versions: item.detail.versions + 1,
      lastModified: { by: 'Alex', device: 'Laptop', at: new Date(this.now()).toISOString() },
    };
  }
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
  const haystack = [item.detail.title, item.subtitle, ...item.detail.urls, ...item.detail.tags].join('\n');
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
