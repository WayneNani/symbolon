import type {
  SshAgentBackend,
  SshAgentStatus,
  SshConfirmation,
  SshDecision,
  SshKeyInfo,
  SshKeySettings,
  SshKind,
  SshLogEntry,
} from './ssh-types';
import { BackendError, type BackendErrorCode, type CopyResult, type ItemDetail, type LockState } from './types';

/** What the fake SSH agent needs of the FakeBackend. */
export interface FakeSshHost {
  locked: () => boolean;
  /** A live item, or undefined. */
  item: (itemId: string) => ItemDetail | undefined;
  /** Adds an ssh-key item with a public key line and returns its id. */
  add: (vaultId: string, title: string, publicKey: string) => string;
  onLockChange: (listener: (state: LockState) => void) => () => void;
  now: () => number;
  clipboardSeconds: number;
}

type SshMethod = Exclude<keyof SshAgentBackend, 'onRequest'>;

/** The socket path the fake reports (an example path, never used). */
export const FAKE_SOCKET = '/run/user/1000/symbolon/ssh-agent.sock';
const MAX_LIFETIME = 7 * 24 * 60;
const CONFIRM_MS = 30_000;

/** A placeholder fingerprint derived from the public key line (no cryptography; the fake never holds keys). */
export function fakeFingerprint(publicKey: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  let h = 7;
  for (let i = 0; i < 43; i++) {
    h = (h * 31 + publicKey.charCodeAt(i % publicKey.length)) % 1_000_003;
    out += alphabet.charAt(h % 64);
  }
  return `SHA256:${out}`;
}

/** The commands of SshKeyInfo.gitSetup. */
function gitSetup(publicKey: string): string {
  const key = publicKey.split(' ').slice(0, 2).join(' ');
  return `git config --global gpg.format ssh\ngit config --global user.signingKey "key::${key}"\ngit config --global commit.gpgSign true`;
}

/** In-memory SshAgentBackend for tests and the preview: settings, a log and one dialog at a time. */
export class FakeSsh implements SshAgentBackend {
  /** Every copyPublicKey request. */
  readonly copied: string[] = [];
  /** Every item saveKey wrote into a file. */
  readonly savedKeys: string[] = [];
  /** Test hook: what saveKey returns; false stands for a cancelled dialog. */
  saves = true;
  private readonly signing = new Set<string>();
  private enabled = true;
  private readonly settings = new Map<string, SshKeySettings>();
  /** Keys loaded once, with their lifetime in minutes. */
  private readonly once = new Map<string, number>();
  private readonly log: SshLogEntry[] = [];
  private dialog: { confirmation: SshConfirmation; resolve: (decision: SshDecision) => void } | null = null;
  private readonly listeners = new Set<() => void>();
  private readonly failures = new Map<SshMethod, BackendErrorCode>();
  private sequence = 0;
  /** Test hook: the problem getAgent reports. */
  problem: SshAgentStatus['problem'] = null;
  /** Test hook: false stands for an app that runs no agent (no socket path). */
  available = true;
  /** Test hook: a problem of the key of an item. */
  readonly keyProblems = new Map<string, NonNullable<SshKeyInfo['problem']>>();

  constructor(private readonly host: FakeSshHost) {
    host.onLockChange((state) => {
      if (state === 'locked') {
        this.once.clear();
        this.dialog?.resolve('deny');
      }
    });
  }

  setFailure(method: SshMethod, code: BackendErrorCode | null): void {
    if (code === null) {
      this.failures.delete(method);
      return;
    }
    this.failures.set(method, code);
  }

  getAgent(): Promise<SshAgentStatus> {
    return this.call('getAgent', () => {
      const loadedKeys = this.loadedIds().length;
      return {
        available: this.available,
        enabled: this.enabled,
        running: this.enabled && loadedKeys > 0,
        socket: this.available ? FAKE_SOCKET : null,
        problem: this.problem,
        loadedKeys,
      };
    });
  }

  setAgentEnabled(enabled: boolean): Promise<void> {
    return this.call('setAgentEnabled', () => {
      this.enabled = enabled;
    });
  }

  getKey(itemId: string): Promise<SshKeyInfo> {
    return this.call('getKey', () => {
      const publicKey = this.publicKey(itemId);
      const settings = this.settings.get(itemId);
      const once = this.once.has(itemId);
      const load = settings === undefined ? (once ? 'once' : 'off') : settings.load;
      const [keyType = '', , comment = ''] = publicKey.split(' ');
      const problem = this.keyProblems.get(itemId) ?? null;
      const invalid = problem === 'invalid';
      return {
        keyType: invalid ? '' : keyType,
        fingerprint: invalid ? '' : fakeFingerprint(publicKey),
        publicKey,
        comment,
        problem,
        available: this.available,
        load,
        lifetimeMinutes: settings?.lifetimeMinutes ?? this.once.get(itemId) ?? 0,
        onDemand: settings?.onDemand ?? false,
        loaded: this.enabled && load !== 'off',
        confirm: true,
        gitSigning: this.signing.has(itemId),
        gitSetup: invalid ? '' : gitSetup(publicKey),
      };
    });
  }

  setKey(itemId: string, settings: SshKeySettings): Promise<void> {
    return this.call('setKey', () => {
      this.publicKey(itemId);
      if (settings.lifetimeMinutes < 0 || settings.lifetimeMinutes > MAX_LIFETIME) {
        throw new BackendError('invalid');
      }
      this.settings.delete(itemId);
      this.once.delete(itemId);
      if (settings.load === 'always') {
        this.settings.set(itemId, { ...settings });
      }
      if (settings.load === 'once') {
        this.once.set(itemId, settings.lifetimeMinutes);
      }
    });
  }

  copyPublicKey(itemId: string): Promise<CopyResult> {
    return this.call('copyPublicKey', () => {
      this.copied.push(this.publicKey(itemId));
      return { clearsAfterSeconds: this.host.clipboardSeconds };
    });
  }

  generateKey(vaultId: string, title: string, comment: string, kind: SshKind): Promise<string> {
    const type = { ed25519: 'ssh-ed25519', ecdsa: 'ecdsa-sha2-nistp256', rsa: 'ssh-rsa' }[kind];
    return this.call('generateKey', () => this.host.add(vaultId, title, `${type} AAAAexample${title} ${comment}`.trim()));
  }

  saveKey(itemId: string): Promise<boolean> {
    return this.call('saveKey', () => {
      if (this.saves) {
        this.savedKeys.push(itemId);
      }
      return this.saves;
    });
  }

  setUpGitSigning(itemId: string): Promise<CopyResult> {
    return this.call('setUpGitSigning', () => {
      this.copied.push(gitSetup(this.publicKey(itemId)));
      this.signing.add(itemId);
      return { clearsAfterSeconds: this.host.clipboardSeconds };
    });
  }

  getLog(): Promise<SshLogEntry[]> {
    return this.call('getLog', () => this.log.map((entry) => ({ ...entry })));
  }

  getConfirmation(): Promise<SshConfirmation | null> {
    return this.call('getConfirmation', () => (this.dialog === null ? null : { ...this.dialog.confirmation }));
  }

  answerConfirmation(id: string, decision: SshDecision): Promise<void> {
    return this.call('answerConfirmation', () => {
      if (this.dialog?.confirmation.id !== id) {
        throw new BackendError('not-found');
      }
      this.dialog.resolve(decision);
    });
  }

  onRequest(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /**
   * Test and preview hook: a client asks to sign. The dialog opens (listeners are told) and the promise resolves
   * with the answer; the answer is logged. `expire()` stands for the backend's 30-second timeout.
   */
  request(fields: Partial<SshConfirmation> = {}): Promise<SshDecision> {
    this.sequence += 1;
    const confirmation: SshConfirmation = {
      id: String(this.sequence),
      title: 'SSH deploy-key',
      comment: 'deploy@web-01',
      fingerprint: fakeFingerprint('deploy'),
      kind: 'login',
      user: 'git',
      namespace: '',
      destination: fakeFingerprint('host'),
      forwarded: false,
      unbound: false,
      program: '/usr/bin/ssh',
      expiresAt: new Date(this.host.now() + CONFIRM_MS).toISOString(),
      ...fields,
    };
    return new Promise<SshDecision>((resolve) => {
      this.dialog = {
        confirmation,
        resolve: (decision) => {
          this.dialog = null;
          this.log.unshift({
            at: new Date(this.host.now()).toISOString(),
            fingerprint: confirmation.fingerprint,
            title: confirmation.title === '' ? null : confirmation.title,
            kind: confirmation.kind,
            user: confirmation.user,
            namespace: confirmation.namespace,
            destination: confirmation.destination,
            forwarded: confirmation.forwarded,
            program: confirmation.program,
            allowed: decision !== 'deny',
            reason: decision === 'deny' ? 'not confirmed' : '',
          });
          this.notify();
          resolve(decision);
        },
      };
      this.notify();
    });
  }

  /** Test hook: the open dialog runs out (a denial). */
  expire(): void {
    this.dialog?.resolve('deny');
  }

  private notify(): void {
    for (const listener of this.listeners) {
      listener();
    }
  }

  private loadedIds(): string[] {
    return [...this.settings.keys(), ...this.once.keys()].filter((id) => this.host.item(id) !== undefined);
  }

  /** The public key line of a live ssh-key item; other items are "invalid". */
  private publicKey(itemId: string): string {
    const item = this.host.item(itemId);
    if (item === undefined) {
      throw new BackendError('not-found');
    }
    const field = item.fields.find((f) => f.kind === 'ssh-public-key');
    if (item.type !== 'ssh-key' || field?.value == null) {
      throw new BackendError('invalid');
    }
    return field.value;
  }

  private call<T>(method: SshMethod, run: () => T): Promise<T> {
    return new Promise<T>((resolve) => {
      const failure = this.failures.get(method);
      if (failure !== undefined) {
        throw new BackendError(failure);
      }
      if (this.host.locked()) {
        throw new BackendError('locked');
      }
      resolve(run());
    });
  }
}
