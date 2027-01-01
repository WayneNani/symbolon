import type { EnrolledKey, SecurityKeyBackend, SecurityKeyStatus } from './securitykey-types';
import { fakeName } from './fake-settings';
import { BackendError, type ItemDetail, type ItemSummary, type KeyPasskeys, type SignInWay } from './types';

/** The PIN of every fake security key. */
export const FAKE_KEY_PIN = '1234';

/** The most keys of one device (spec/07 KS-9). */
export const FAKE_MAX_KEYS = 4;

/** The AAGUIDs the fake keys report in turn: a known model, then one that hides it (all zeros). */
const FAKE_AAGUIDS = ['cb69481e8ff7403993ec0a2729a154a8', '00000000000000000000000000000000'];
/** The confirmed models of the fake keys (05 SK-4a): the first AAGUID passes the attestation check. */
const FAKE_MODELS: Record<string, string> = { cb69481e8ff7403993ec0a2729a154a8: 'YubiKey 5 Series' };

/** The passkeys on the connected key: of two sample logins, one of them documented already, and one that matches none. */
const FAKE_RESIDENTS = [
  { rpId: 'git.example.org', user: 'alex' },
  { rpId: 'mail.example.org', user: 'alex' },
  { rpId: 'login.microsoft.com', user: 'alex@example.org' },
];

/** The codes the test hook `fail` can inject into the next ceremony. */
export type FakeKeyFailure =
  | 'security-key'
  | 'security-key-unknown'
  | 'unlock-failed'
  | 'changed'
  | 'security-key-unsuitable'
  | 'security-key-enrolled'
  | 'security-key-busy'
  | 'security-key-broker'
  | 'unavailable';

/** How the server answers a pending setup with keys at the next unlock (spec/05 §1.1 step 6); null: it creates it. */
export type FakeSetupAnswer = 'unavailable' | 'setup-refused' | null;

/** The server step of a stored setup with keys: at the server, waiting for an unlock, refused. */
export type FakeSetupState = 'done' | 'pending' | 'refused';

/** A key anchored by an account creation with keys (FakeAccount.enrollSetupKey). */
export interface FakeAnchoredKey {
  id: string;
  name: string;
  aaguid: string;
  /** The origin is confirmed (05 SK-4a): the model name of the AAGUID; "" when not confirmed. */
  model: string;
}

/** The state a FakeSecurityKey starts with. */
export interface FakeSecurityKeyState {
  /** Keys enrolled at the start. */
  keys: number;
  /** The key store still holds its copy (spec/07 KS-11). */
  keyStoreCopy: boolean;
  /** How many of the first keys are passkey authorities of the account already (KS-13). Default none. */
  authorities?: number;
}

/** The items of the fake, for reading a key. */
interface FakeLogins {
  logins: () => { detail: ItemDetail; summary: ItemSummary }[];
  set: (itemId: string, way: SignInWay, present: boolean) => void;
}

/** A key of the device in the fake. */
interface FakeKey {
  id: string;
  name: string;
  aaguid: string;
  /** A passkey authority of the account (KS-13a); its anchor and authority entry count as one key (KS-14f). */
  authority: boolean;
  /** Kept a lock of this device only (DeclineKeyAuthority, or "protect only this device" at the setup). */
  deviceOnly: boolean;
}

/**
 * In-memory SecurityKeyBackend for tests and the preview: up to FAKE_MAX_KEYS keys, each with PIN FAKE_KEY_PIN. Every
 * enrolment adds the "connected" key as a new one.
 */
export class FakeSecurityKey implements SecurityKeyBackend {
  /** Test hook: the next unlock or enrolment rejects with this code. */
  fail: FakeKeyFailure | null = null;
  /** Test hook: how the server answers the next unlock of a pending setup (spec/05 §1.1 step 6). */
  server: FakeSetupAnswer = null;
  /** Test hook: whether the next anchored key's origin is confirmed (05 SK-4a); null: the keys alternate. */
  nextConfirmed: boolean | null = null;
  /**
   * Test hook: the id of the key registerKeyAuthority finds connected; null: the first key that is no authority yet.
   * An id that is none of this device's keys stands for a foreign key.
   */
  connected: string | null = null;
  /** Every registration that succeeded: the key and the passkey's name in the account (test hook). */
  readonly registered: { id: string; name: string }[] = [];
  /** The passkeys on the connected key (test hook). */
  residents: { rpId: string; user: string }[] = FAKE_RESIDENTS;

  private keys: FakeKey[] = [];
  private keyStoreCopy: boolean;
  private serial = 0;
  private setup: FakeSetupState = 'done';

  constructor(
    initial: FakeSecurityKeyState,
    private readonly locked: () => boolean,
    private readonly unlocked: () => void,
    private readonly items: FakeLogins,
  ) {
    this.keyStoreCopy = initial.keyStoreCopy;
    for (let i = 0; i < initial.keys; i++) {
      this.add(i < (initial.authorities ?? 0));
    }
  }

  private readonly listeners = new Set<(number: number) => void>();

  onTouch(listener: (number: number) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** The key starts to wait for touch number n (test hook). */
  touch(n: number): void {
    this.listeners.forEach((listener) => {
      listener(n);
    });
  }

  private add(authority = false): void {
    const index = this.nextConfirmed === null ? this.serial % FAKE_AAGUIDS.length : Number(!this.nextConfirmed);
    const aaguid = FAKE_AAGUIDS[index] ?? '';
    this.nextConfirmed = null;
    this.serial++;
    this.keys.push({ id: `fake-key-${String(this.serial)}`, name: '', aaguid, authority, deviceOnly: false });
  }

  private check(pin: string): void {
    if (this.fail !== null) {
      const code = this.fail;
      this.fail = null;
      throw new BackendError(code);
    }
    if (pin === '') {
      throw new BackendError('pin-required');
    }
    if (pin !== FAKE_KEY_PIN) {
      throw new BackendError('pin-invalid');
    }
  }

  private unlockedOnly(): void {
    if (this.locked()) {
      throw new BackendError('locked');
    }
  }

  getSecurityKey(): Promise<SecurityKeyStatus> {
    // The AAGUIDs and the checks are sealed: the Go side reports them only while unlocked.
    const hidden = this.locked();
    const keys: EnrolledKey[] = this.keys.map((k) => ({
      id: k.id,
      name: hidden ? '' : k.name,
      aaguid: hidden ? '' : k.aaguid,
      model: hidden ? '' : (FAKE_MODELS[k.aaguid] ?? ''),
      authority: k.authority,
      canRegister: !hidden && !k.authority,
      deviceOnly: !hidden && k.deviceOnly,
    }));
    return Promise.resolve({
      available: true,
      enrolled: keys.length > 0,
      keys,
      keyStoreCopy: this.keyStoreCopy,
      max: FAKE_MAX_KEYS,
      setupPending: this.setup !== 'done',
      setupRefused: this.setup === 'refused',
      // 05 §1.1 step 7: offered on a device that only keys open, for keys the user did not keep for this device.
      authorityPending: !hidden && !this.keyStoreCopy && this.keys.some((k) => !k.authority && !k.deviceOnly),
    });
  }

  /** A pending setup goes to the server first (05 §1.1 step 6); an unreachable or refusing server keeps it. */
  unlockWithSecurityKey(pin: string): Promise<void> {
    return new Promise((resolve) => {
      if (this.keys.length === 0) {
        throw new BackendError('invalid');
      }
      this.check(pin);
      if (this.setup !== 'done' && this.server !== null) {
        const code = this.server;
        this.server = null;
        this.setup = code === 'setup-refused' ? 'refused' : 'pending';
        throw new BackendError(code);
      }
      this.setup = 'done';
      this.unlocked();
      resolve();
    });
  }

  /**
   * Anchors the connected key for a new account (spec/05 §1.1 steps 2–4): a ceremony as enrollSecurityKey (the
   * test hook `fail`, the PIN), while locked. Returns the new key; nothing is stored until storeSetup.
   */
  anchor(pin: string): FakeAnchoredKey {
    this.check(pin);
    this.serial++;
    const confirmed = this.nextConfirmed ?? this.serial % 2 === 1;
    this.nextConfirmed = null;
    const aaguid = FAKE_AAGUIDS[confirmed ? 0 : 1] ?? '';
    return { id: `fake-key-${String(this.serial)}`, name: '', aaguid, model: FAKE_MODELS[aaguid] ?? '' };
  }

  /**
   * Signs in with the connected key (spec/05 SK-7): a ceremony as unlockWithSecurityKey (the test hook `fail`, e.g.
   * "security-key-unknown" for a key that is no passkey of the account, and the PIN), while locked.
   */
  signIn(pin: string): void {
    this.check(pin);
  }

  /**
   * Stores a setup's keys as the device's only way in (KS-14a), the state of its server step and whether the user chose
   * "protect only this device" (05 §1.1 step 1).
   */
  storeSetup(keys: readonly FakeAnchoredKey[], setup: FakeSetupState, deviceOnly: boolean): void {
    this.keys = keys.map((k) => ({ id: k.id, name: k.name, aaguid: k.aaguid, authority: false, deviceOnly }));
    this.keyStoreCopy = false;
    this.setup = setup;
  }

  /** Discards a stored setup that the server refused (CancelSetup, while locked); whether there was one. */
  discardSetup(): boolean {
    if (!this.locked() || this.setup !== 'refused') {
      return false;
    }
    this.keys = [];
    this.keyStoreCopy = true;
    this.setup = 'done';
    return true;
  }

  enrollSecurityKey(pin: string): Promise<void> {
    return new Promise((resolve) => {
      this.unlockedOnly();
      if (this.keys.length >= FAKE_MAX_KEYS) {
        throw new BackendError('invalid');
      }
      this.check(pin);
      this.add();
      this.connected = `fake-key-${String(this.serial)}`;
      resolve();
    });
  }

  removeSecurityKey(id: string): Promise<void> {
    return new Promise((resolve) => {
      this.unlockedOnly();
      const index = this.keys.findIndex((k) => k.id === id);
      if (index < 0) {
        throw new BackendError('not-found');
      }
      if (this.keys.length === 1 && !this.keyStoreCopy) {
        throw new BackendError('security-key-last');
      }
      this.keys.splice(index, 1);
      resolve();
    });
  }

  renameSecurityKey(id: string, name: string): Promise<void> {
    return new Promise((resolve) => {
      this.unlockedOnly();
      const key = this.keys.find((k) => k.id === id);
      if (key === undefined) {
        throw new BackendError('not-found');
      }
      key.name = fakeName(name);
      resolve();
    });
  }

  /** A key ceremony as unlockWithSecurityKey after the checks of the Go side (KS-11, KS-14d). */
  removeKeyStoreCopy(pin: string): Promise<void> {
    return new Promise((resolve) => {
      this.unlockedOnly();
      if (!this.keyStoreCopy) {
        resolve();
        return;
      }
      if (this.keys.length === 0) {
        throw new BackendError('invalid');
      }
      this.check(pin);
      this.keyStoreCopy = false;
      resolve();
    });
  }

  /**
   * Registers the connected key as a passkey authority of the account (05 §1.1 step 7, KS-13a): the checks of the Go
   * side, then a ceremony as enrollSecurityKey (the test hook `fail`, the PIN). The key is listed once afterwards
   * (KS-14f).
   */
  registerKeyAuthority(pin: string, name: string, keys: readonly string[], anyway: boolean): Promise<void> {
    return new Promise((resolve) => {
      this.unlockedOnly();
      if (name.trim() === '' || !this.keys.some((k) => !k.authority && keys.includes(k.id))) {
        throw new BackendError('invalid');
      }
      this.check(pin);
      const key =
        this.connected === null ? this.keys.find((k) => !k.authority && keys.includes(k.id)) : this.keys.find((k) => k.id === this.connected);
      if (key === undefined || key.authority || !keys.includes(key.id)) {
        throw new BackendError('security-key-unknown');
      }
      if (FAKE_MODELS[key.aaguid] === undefined && !anyway) {
        throw new BackendError('security-key-unconfirmed');
      }
      key.authority = true;
      key.name ||= name.trim();
      this.registered.push({ id: key.id, name: key.name });
      resolve();
    });
  }

  declineKeyAuthority(id: string): Promise<void> {
    return new Promise((resolve) => {
      this.unlockedOnly();
      const key = this.keys.find((k) => k.id === id);
      if (key === undefined) {
        throw new BackendError('not-found');
      }
      key.deviceOnly = true;
      resolve();
    });
  }

  /** Matches by website and user name as App.ReadKeyPasskeys, without its cases for shortened names. */
  readKeyPasskeys(pin: string, name: string): Promise<KeyPasskeys> {
    return new Promise((resolve) => {
      this.unlockedOnly();
      this.check(pin);
      const logins = this.items.logins();
      const names = (detail: ItemDetail) => detail.signIn.some((way) => way.kind === 'passkey' && way.where === name);
      const found = new Set<string>();
      const passkeys = this.residents.map(({ rpId, user }) => {
        const site = logins.filter(({ detail }) => detail.urls.some((url) => `.${new URL(url).hostname}`.endsWith(`.${rpId}`)));
        const own = site.filter(({ detail }) => detail.fields.some((field) => field.value === user));
        const [match] = own.length === 1 ? own : [];
        if (match !== undefined) {
          found.add(match.detail.id);
        }
        const known = match !== undefined && names(match.detail);
        return { rpId, user, items: site.map(({ summary }) => summary), itemId: match?.detail.id ?? '', known };
      });
      const missing = logins.filter(({ detail }) => names(detail) && !found.has(detail.id)).map(({ summary }) => summary);
      resolve({ passkeys, missing });
    });
  }

  setKeyPasskey(itemId: string, name: string, present: boolean): Promise<void> {
    return new Promise((resolve) => {
      this.unlockedOnly();
      this.items.set(itemId, { kind: 'passkey', where: name }, present);
      resolve();
    });
  }
}
