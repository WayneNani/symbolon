/** The background with a fake browser, a fake app and the jsdom document as the active tab, for the service tests. */
import { expect } from 'vitest';
import type { Api, ContentRequest, PairingStore, Tab } from '../background/api';
import { Background, type Deps, type PopupState } from '../background/service';
import { answer } from '../content/handler';
import { AppError, type Channel } from '../protocol/channel';
import type { Pairing } from '../protocol/pairing';
import { FakeApp, Pipe } from './fake-app';
import { random, subtle } from './helpers';
import { fakeLayout, load } from './layout';

const caller = 'symbolon@symbolon.space';
export const ORIGIN = 'https://login.example.org';

const page = `<form action="/s"><input id="u" data-rect="0 0 100 20"><input id="p" type="password" data-rect="0 30 100 20"></form>
<input id="otp" autocomplete="one-time-code" data-rect="0 60 100 20">`;

/** Loads a login page into the document and an app that knows one login. */
export class World {
  app = new FakeApp();
  tab: Tab | null = { id: 7, url: `${ORIGIN}/signin` };
  pageOrigin = ORIGIN;
  session = new Map<string, unknown>();
  badges = new Map<number, string>();
  injected = 0;
  pairing: Pairing | null = null;
  verifies = false;
  /** The hosts with passkeys switched on. */
  granted = new Set<string>();
  now = 1_000_000;
  /** What the next channel does: run a pairing, serve, or fail like a missing host. */
  mode: 'pair' | 'serve' | 'no-app' | 'locked' = 'serve';
  /** What a locked app does with `wake`; "old" is a host that does not know it and ends. */
  wake: 'awake' | 'denied' | 'busy' | 'never' | 'old' = 'awake';
  typed: ((codeE: string) => string) | undefined;
  wakes = 0;
  pipes: Pipe[] = [];
  appPairing: Promise<void> = Promise.resolve();

  api: Api = {
    connectNative: () => {
      throw new Error('not used');
    },
    activeTab: () => Promise.resolve(this.tab),
    inject: () => {
      this.injected++;
      return Promise.resolve();
    },
    toTab: (_id: number, m: ContentRequest) => Promise.resolve(answer(document, fakeLayout(), this.pageOrigin, m)),
    granted: (host) => Promise.resolve(this.granted.has(host)),
    setBadge: (id, text) => {
      this.badges.set(id, text);
      return Promise.resolve();
    },
    sessionGet: (k) => Promise.resolve(this.session.get(k)),
    sessionSet: (k, v) => {
      this.session.set(k, structuredClone(v));
      return Promise.resolve();
    },
    sessionRemove: (k) => {
      this.session.delete(k);
      return Promise.resolve();
    },
  };

  store: PairingStore = {
    load: () => Promise.resolve(this.pairing),
    save: (p) => {
      this.pairing = p;
      return Promise.resolve();
    },
    clear: () => {
      this.pairing = null;
      this.verifies = false;
      return Promise.resolve();
    },
    verifies: () => Promise.resolve(this.verifies),
    saveVerifies: (v) => {
      this.verifies = v;
      return Promise.resolve();
    },
  };

  channel = (): Channel => {
    const pipe = new Pipe();
    this.pipes.push(pipe);
    switch (this.mode) {
      case 'pair':
        this.appPairing = this.app.pair(pipe, caller, this.typed);
        break;
      case 'serve':
        void this.app.serve(pipe, caller).catch(() => undefined);
        break;
      case 'locked':
        void pipe.takeFromExt().then((m) => {
          this.locked(pipe, m['t'] === 'wake');
        });
        break;
      default:
        return {
          send: () => undefined,
          receive: () => Promise.reject(new AppError('no-app')),
          close: () => undefined,
          closed: true,
        };
    }
    return pipe.ext;
  };

  private locked(pipe: Pipe, wake: boolean): void {
    if (!wake) {
      pipe.sendToExt({ t: 'error', code: 'locked' });
      return;
    }
    this.wakes++;
    switch (this.wake) {
      case 'awake': // the user unlocked: the session follows on the same connection
        this.mode = 'serve';
        pipe.sendToExt({ t: 'awake' });
        void this.app.serve(pipe, caller).catch(() => undefined);
        break;
      case 'old':
        pipe.end();
        break;
      case 'never':
        break;
      default:
        pipe.sendToExt({ t: 'error', code: this.wake });
    }
  }

  deps = (channel: () => Channel = this.channel): Deps => ({ api: this.api, store: this.store, subtle, random, caller, now: () => this.now, channel });

  bg = new Background(this.deps());

  /** A background with other channels, as after a restart of the service worker. */
  background(channel: () => Channel): Background {
    return new Background(this.deps(channel));
  }

  constructor() {
    load(page);
    this.app.answers.set('candidates', { items: [{ id: 'v:1', title: 'Login', username: 'alice', totp: true }], passkey: false, verifies: true });
    this.app.answers.set('login', { username: 'alice', password: 'pw-1' });
    this.app.answers.set('totp', { code: '123456', validFor: 20 });
    this.app.answers.set('save', { id: 'v:2' });
    this.app.answers.set('update', { changed: true });
  }

  async state(): Promise<PopupState> {
    const a = await this.bg.popup({ kind: 'state' });
    if (!a.ok) {
      throw new Error(a.error);
    }
    return a.state!;
  }

  async pair(): Promise<void> {
    this.mode = 'pair';
    const start = await this.bg.popup({ kind: 'pair-start' });
    expect(start).toMatchObject({ ok: true });
    await this.appPairing;
    expect(await this.bg.popup({ kind: 'pair-finish', code: this.app.codeA })).toEqual({ ok: true });
    this.mode = 'serve';
  }
}
