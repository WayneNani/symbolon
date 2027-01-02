/**
 * The background's logic (spec/14 §7): it alone talks to the app, keeps the session and the pairing, and answers the
 * popup and the content script. It never stores an item, a title or a user name; a captured login waits in session
 * storage for at most five minutes (BX-27).
 */
import { AppError, type Channel } from '../protocol/channel';
import { AnswerError, candidates, empty, login, saved, totp, updated, type Candidate, type Request } from '../protocol/inner';
import { PairingError, startPairing, type PendingPairing } from '../protocol/pairing';
import { Session } from '../protocol/session';
import { passkeySite, quietKey } from '../passkey/service';
import { siteOf, type Site } from '../lib/origin';
import type { Api, FormInfo, PairingStore } from './api';

/** Why the popup cannot show logins. */
export type Status = 'ok' | 'unpaired' | 'locked' | 'no-app' | 'error';

export interface PendingSave {
  origin: string;
  username: string;
  /** A candidate of the origin with the same user name: the popup offers to update its password. */
  existing: string | null;
}

export interface PopupState {
  paired: boolean;
  status: Status;
  site: Site | null;
  form: FormInfo | null;
  candidates: Candidate[];
  pending: PendingSave | null;
  /** code_e of the running pairing: Firefox closes the popup when the user changes to the app; the next one goes on. */
  pairCode: string | null;
  /** Passkeys on this page (BX-43); null where there can be none. */
  passkeys: PasskeyState | null;
}

export interface PasskeyState {
  on: boolean;
  /** The vault has a passkey for the page. */
  stored: boolean;
  /** The lock can verify the user, so pages see a platform authenticator (BX-48). */
  verifies: boolean;
}

/** Messages of the popup to the background. */
export type PopupRequest =
  | { kind: 'state' }
  | { kind: 'fill'; id: string; allowTarget: string | null }
  | { kind: 'totp'; id: string; allowTarget: string | null }
  | { kind: 'capture' }
  | { kind: 'save'; title: string }
  | { kind: 'update'; id: string }
  | { kind: 'dismiss' }
  | { kind: 'pair-start' }
  | { kind: 'pair-finish'; code: string }
  | { kind: 'unpair' };

/** Answers to the popup. */
export type PopupAnswer =
  | { ok: true; state?: PopupState; code?: string; result?: string }
  | { ok: false; error: string };

interface Captured {
  origin: string;
  username: string;
  password: string;
  at: number;
}

export interface Deps {
  api: Api;
  store: PairingStore;
  subtle: SubtleCrypto;
  random: (n: number) => Uint8Array<ArrayBuffer>;
  /** The caller string of this extension as the host reports it (BX-3). */
  caller: string;
  now: () => number;
  channel: () => Channel;
}

const captureTTL = 5 * 60_000;
const filledTTL = 2 * 60_000;
const pendingKey = (tabId: number) => `pending:${String(tabId)}`;

export class Background {
  private session: Session | null = null;
  private pairing: { pending: PendingPairing; channel: Channel } | null = null;
  /** The password just filled per tab: a submit of the same one is not offered for saving (BX-27). */
  private readonly filled = new Map<number, { password: string; at: number }>();

  constructor(private readonly d: Deps) {}

  /** A message of the popup. */
  async popup(r: PopupRequest): Promise<PopupAnswer> {
    try {
      return await this.handle(r);
    } catch (error) {
      return { ok: false, error: reason(error) };
    }
  }

  private async handle(r: PopupRequest): Promise<PopupAnswer> {
    switch (r.kind) {
      case 'state':
        return { ok: true, state: await this.state() };
      case 'fill':
        return { ok: true, result: await this.fill(r.id, r.allowTarget) };
      case 'totp':
        return this.fillTotp(r.id, r.allowTarget);
      case 'capture':
        await this.capture();
        return { ok: true };
      case 'save':
        await this.save(r.title);
        return { ok: true };
      case 'update':
        await this.update(r.id);
        return { ok: true };
      case 'dismiss':
        await this.dismiss();
        return { ok: true };
      case 'pair-start':
        return { ok: true, code: await this.pairStart() };
      case 'pair-finish':
        await this.pairFinish(r.code);
        return { ok: true };
      case 'unpair':
        await this.call({ op: 'unpair' }, empty);
        await this.forget();
        return { ok: true };
    }
  }

  /** A message of the content script: a submit with a password in frame 0 of a tab (origin from the browser). */
  async captured(tabId: number, frameId: number, origin: string | undefined, values: unknown): Promise<void> {
    const site = siteOf(origin);
    if (frameId !== 0 || site === null || !isLogin(values)) {
      return;
    }
    const filled = this.filled.get(tabId);
    if (filled !== undefined && filled.password === values.password && this.d.now() - filled.at < filledTTL) {
      return;
    }
    const c: Captured = { origin: site.origin, username: values.username, password: values.password, at: this.d.now() };
    await this.d.api.sessionSet(pendingKey(tabId), c);
    await this.d.api.setBadge(tabId, '1');
  }

  private async tab(): Promise<{ id: number; site: Site | null }> {
    const tab = await this.d.api.activeTab();
    if (tab === null) {
      throw new Error('no-tab');
    }
    return { id: tab.id, site: siteOf(tab.url) };
  }

  private async state(): Promise<PopupState> {
    const tab = await this.d.api.activeTab();
    const site = tab === null ? null : siteOf(tab.url);
    const state: PopupState = { paired: false, status: 'unpaired', site, form: null, candidates: [], pending: null, pairCode: null, passkeys: null };
    if ((await this.d.store.load()) === null) {
      state.pairCode = this.pairing === null || this.pairing.channel.closed ? null : this.pairing.pending.codeE;
      return state;
    }
    state.paired = true;
    const form = tab === null || site === null ? null : await this.detect(tab.id);
    if (tab === null || site === null || form === null) {
      // Nothing to fill here, but the popup still says how the app is and offers to unpair.
      state.site = null;
      await this.ask(state, async () => {
        await this.call({ op: 'status' }, empty);
      });
      return state;
    }
    state.form = form;
    await this.d.api.sessionRemove(quietKey(tab.id, site.host)); // the user is back at it (BX-47)
    await this.ask(state, async () => {
      const c = await this.call({ op: 'candidates', origin: site.origin }, candidates);
      await this.d.store.saveVerifies(c.verifies);
      state.candidates = c.items;
      if (passkeySite(site)) {
        state.passkeys = { on: await this.d.api.granted(site.host), stored: c.passkey, verifies: c.verifies };
      }
    });
    const p = (state.pending = await this.pendingOf(tab.id));
    if (p !== null && state.status === 'ok') {
      await this.ask(state, async () => {
        p.existing = (await this.call({ op: 'candidates', origin: p.origin }, candidates)).items.find((c) => c.username === p.username)?.id ?? null;
      });
    }
    return state;
  }

  /** The form of the page; null when the browser lets no script into it (its own pages, its store, error pages). */
  private async detect(tabId: number): Promise<FormInfo | null> {
    try {
      await this.d.api.inject(tabId);
      return ((await this.d.api.toTab(tabId, { kind: 'detect' })) as FormInfo | undefined) ?? null;
    } catch {
      return null;
    }
  }

  /** Runs a request for the popup's state and notes in it how the app answered; a pairing the app dropped goes. */
  private async ask(state: PopupState, request: () => Promise<void>): Promise<void> {
    try {
      await request();
      state.status = 'ok';
    } catch (error) {
      state.status = statusOf(error);
      if (state.status === 'unpaired') {
        await this.forget();
        state.paired = false;
      }
    }
  }

  private async pendingOf(tabId: number): Promise<PendingSave | null> {
    const c = await this.captureOf(tabId);
    return c === null ? null : { origin: c.origin, username: c.username, existing: null };
  }

  private async captureOf(tabId: number): Promise<Captured | null> {
    const c = (await this.d.api.sessionGet(pendingKey(tabId))) as Captured | undefined;
    if (c === undefined) {
      return null;
    }
    if (this.d.now() - c.at > captureTTL) {
      await this.dropCapture(tabId);
      return null;
    }
    return c;
  }

  private async dropCapture(tabId: number): Promise<void> {
    await this.d.api.sessionRemove(pendingKey(tabId));
    await this.d.api.setBadge(tabId, '');
  }

  /** Fills the login the user picked (BX-26): the app re-checks the origin, the content script does it again. */
  private async fill(id: string, allowTarget: string | null): Promise<string> {
    const { id: tabId, site } = await this.tab();
    if (site === null) {
      throw new Error('no-site');
    }
    const l = await this.call({ op: 'login', origin: site.origin, id }, login);
    await this.d.api.inject(tabId);
    const result = (await this.d.api.toTab(tabId, { kind: 'fill', origin: site.origin, ...l, allowTarget })) as string;
    if (result === 'filled') {
      this.filled.set(tabId, { password: l.password, at: this.d.now() });
    }
    return result;
  }

  private async fillTotp(id: string, allowTarget: string | null): Promise<PopupAnswer> {
    const { id: tabId, site } = await this.tab();
    if (site === null) {
      throw new Error('no-site');
    }
    const t = await this.call({ op: 'totp', origin: site.origin, id }, totp);
    await this.d.api.inject(tabId);
    const result = (await this.d.api.toTab(tabId, { kind: 'fill-code', origin: site.origin, code: t.code, allowTarget })) as string;
    return { ok: true, result, code: t.code };
  }

  /** Takes the values currently in the page's form as a login to save (BX-27, on the user's click). */
  private async capture(): Promise<void> {
    const { id: tabId, site } = await this.tab();
    if (site === null) {
      throw new Error('no-site');
    }
    await this.d.api.inject(tabId);
    const values = await this.d.api.toTab(tabId, { kind: 'read', origin: site.origin });
    if (!isLogin(values)) {
      throw new Error('no-field');
    }
    await this.captured(tabId, 0, site.origin, values);
  }

  private async save(title: string): Promise<void> {
    const { id: tabId } = await this.tab();
    const c = await this.captureOf(tabId);
    if (c === null) {
      throw new Error('nothing');
    }
    const host = new URL(c.origin).hostname;
    await this.call({ op: 'save', origin: c.origin, title: title.trim() === '' ? host : title.trim(), username: c.username, password: c.password }, saved);
    await this.dropCapture(tabId);
  }

  private async update(id: string): Promise<void> {
    const { id: tabId } = await this.tab();
    const c = await this.captureOf(tabId);
    if (c === null) {
      throw new Error('nothing');
    }
    await this.call({ op: 'update', origin: c.origin, id, password: c.password }, updated);
    await this.dropCapture(tabId);
  }

  private async dismiss(): Promise<void> {
    const { id: tabId } = await this.tab();
    await this.dropCapture(tabId);
  }

  /** Starts a pairing and returns code_e for the popup (BX-10). */
  private async pairStart(): Promise<string> {
    this.pairing?.channel.close();
    this.pairing = null;
    const channel = this.d.channel();
    try {
      const pending = await startPairing(this.d.subtle, this.d.random, this.d.caller, channel);
      this.pairing = { pending, channel };
      return pending.codeE;
    } catch (error) {
      channel.close();
      throw error;
    }
  }

  /** Completes the pairing with code_a (BX-12). A wrong code may be tried again (three times in all). */
  private async pairFinish(code: string): Promise<void> {
    const p = this.pairing;
    if (p === null) {
      throw new Error('no-pairing');
    }
    try {
      const pairing = await p.pending.finish(code);
      await this.d.store.save(pairing);
    } catch (error) {
      if (!(error instanceof PairingError) || error.reason !== 'code') {
        this.endPairing();
      }
      throw error;
    }
    this.endPairing();
    this.dropSession();
  }

  private endPairing(): void {
    this.pairing?.channel.close();
    this.pairing = null;
  }

  private async forget(): Promise<void> {
    this.dropSession();
    await this.d.store.clear();
  }

  private dropSession(): void {
    this.session?.close();
    this.session = null;
  }

  /**
   * One request in the session. A session that broke is dropped; a read is then sent once more in a new session, a
   * write never: its answer may have been lost after the app wrote, and a second save would duplicate the item.
   */
  private async call<T>(r: Request, parse: (ok: Record<string, unknown>) => T): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      const s = await this.open();
      try {
        return parse(await s.call(r));
      } catch (error) {
        if (error instanceof AnswerError) {
          throw error;
        }
        this.dropSession();
        if (attempt > 0 || writes.has(r.op)) {
          throw error;
        }
      }
    }
  }

  private async open(): Promise<Session> {
    if (this.session !== null) {
      return this.session;
    }
    const pairing = await this.d.store.load();
    if (pairing === null) {
      throw new AppError('unpaired');
    }
    const channel = this.d.channel();
    try {
      this.session = await Session.open(this.d.subtle, this.d.random, channel, pairing, this.d.caller);
    } catch (error) {
      channel.close();
      throw error;
    }
    return this.session;
  }
}

/** Requests that change the vault: sent at most once (call). */
const writes: ReadonlySet<Request['op']> = new Set<Request['op']>(['save', 'update']);

function isLogin(v: unknown): v is { username: string; password: string } {
  if (typeof v !== 'object' || v === null) {
    return false;
  }
  const o = v as Record<string, unknown>;
  return typeof o['username'] === 'string' && typeof o['password'] === 'string' && o['password'] !== '';
}

function statusOf(error: unknown): Status {
  if (error instanceof AppError) {
    switch (error.code) {
      case 'locked':
        return 'locked';
      case 'unpaired':
        return 'unpaired';
      case 'no-app':
      case 'closed':
        return 'no-app';
    }
  }
  if (error instanceof AnswerError && error.code === 'locked') {
    return 'locked';
  }
  return 'error';
}

/** A short reason word for the popup (no message text of an exception reaches the UI). */
function reason(error: unknown): string {
  if (error instanceof AppError || error instanceof AnswerError) {
    return error.code;
  }
  if (error instanceof PairingError) {
    return `pairing-${error.reason}`;
  }
  if (error instanceof Error && /^[a-z-]+$/.test(error.message)) {
    return error.message;
  }
  return 'error';
}
