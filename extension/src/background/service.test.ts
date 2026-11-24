import { beforeEach, describe, expect, it } from 'vitest';
import { answer } from '../content/handler';
import { AppError, type Channel } from '../protocol/channel';
import type { Pairing } from '../protocol/pairing';
import { FakeApp, Pipe } from '../test/fake-app';
import { random, subtle } from '../test/helpers';
import { fakeLayout, load } from '../test/layout';
import type { Api, ContentRequest, PairingStore, Tab } from './api';
import { Background, type PopupAnswer, type PopupState } from './service';

const caller = 'symbolon@symbolon.tools';
const ORIGIN = 'https://login.example.org';
const page = `<form action="/s"><input id="u" data-rect="0 0 100 20"><input id="p" type="password" data-rect="0 30 100 20"></form>
<input id="otp" autocomplete="one-time-code" data-rect="0 60 100 20">`;

class World {
  app = new FakeApp();
  tab: Tab | null = { id: 7, url: `${ORIGIN}/signin` };
  pageOrigin = ORIGIN;
  session = new Map<string, unknown>();
  badges = new Map<number, string>();
  injected = 0;
  pairing: Pairing | null = null;
  now = 1_000_000;
  /** What the next channel does: run a pairing, serve, or fail like a missing host. */
  mode: 'pair' | 'serve' | 'no-app' | 'locked' = 'serve';
  typed: ((codeE: string) => string) | undefined;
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
        void pipe.takeFromExt().then(() => {
          pipe.sendToExt({ t: 'error', code: 'locked' });
        });
        break;
      default:
        return {
          send: () => undefined,
          receive: () => Promise.reject(new AppError('no-app')),
          close: () => undefined,
        };
    }
    return pipe.ext;
  };

  bg = new Background({ api: this.api, store: this.store, subtle, random, caller, now: () => this.now, channel: this.channel });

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

const input = (sel: string) => document.querySelector<HTMLInputElement>(sel)!;
const err = (a: PopupAnswer) => (a.ok ? null : a.error);

let w: World;
beforeEach(() => {
  load(page);
  w = new World();
  w.app.answers.set('candidates', { items: [{ id: 'v:1', title: 'Login', username: 'alice', totp: true }] });
  w.app.answers.set('login', { username: 'alice', password: 'pw-1' });
  w.app.answers.set('totp', { code: '123456', validFor: 20 });
  w.app.answers.set('save', { id: 'v:2' });
  w.app.answers.set('update', { changed: true });
});

describe('Background', () => {
  it('reports an unpaired extension and pairs with the two codes', async () => {
    expect(await w.state()).toMatchObject({ paired: false, status: 'unpaired', site: { origin: ORIGIN } });
    w.mode = 'pair';
    const start = await w.bg.popup({ kind: 'pair-start' });
    expect(start.ok && /^\d{8}$/.test(start.code ?? '')).toBe(true);
    await w.appPairing;
    expect(err(await w.bg.popup({ kind: 'pair-finish', code: '000000x' }))).toBe('pairing-code');
    expect(await w.bg.popup({ kind: 'pair-finish', code: w.app.codeA })).toEqual({ ok: true });
    expect(w.pairing?.key.extractable).toBe(false);
    expect(err(await w.bg.popup({ kind: 'pair-finish', code: '1' }))).toBe('no-pairing');
    // A new start drops an unfinished pairing; a denial ends it.
    w.typed = () => 'wrong';
    await w.bg.popup({ kind: 'pair-start' });
    expect(await w.bg.popup({ kind: 'pair-start' })).toMatchObject({ ok: true });
    expect(err(await w.bg.popup({ kind: 'pair-finish', code: '1' }))).toBe('denied');
    w.mode = 'locked';
    expect(err(await w.bg.popup({ kind: 'pair-start' }))).toBe('locked');
  });

  it('shows candidates and the form, fills on a pick and re-checks the page', async () => {
    await w.pair();
    const s = await w.state();
    expect(s).toMatchObject({ paired: true, status: 'ok', form: { password: true, username: true, otp: true, target: null } });
    expect(s.candidates.map((c) => c.title)).toEqual(['Login']);
    expect(w.app.requests.at(-1)).toEqual({ op: 'candidates', origin: ORIGIN });
    expect(await w.bg.popup({ kind: 'fill', id: 'v:1', allowTarget: null })).toEqual({ ok: true, result: 'filled' });
    expect(w.app.requests.at(-1)).toEqual({ op: 'login', origin: ORIGIN, id: 'v:1' });
    expect(input('#u').value).toBe('alice');
    expect(input('#p').value).toBe('pw-1');
    // The page navigated meanwhile: the content script refuses.
    w.pageOrigin = 'https://evil.example';
    expect(await w.bg.popup({ kind: 'fill', id: 'v:1', allowTarget: null })).toEqual({ ok: true, result: 'origin' });
    w.pageOrigin = ORIGIN;
    expect(await w.bg.popup({ kind: 'totp', id: 'v:1' })).toEqual({ ok: true, result: 'filled', code: '123456' });
    expect(input('#otp').value).toBe('123456');
    w.app.answers.set('login', 'not-found');
    expect(err(await w.bg.popup({ kind: 'fill', id: 'x', allowTarget: null }))).toBe('not-found');
  });

  it('offers to save a submitted login, but not the one just filled', async () => {
    await w.pair();
    await w.bg.popup({ kind: 'fill', id: 'v:1', allowTarget: null });
    await w.bg.captured(7, 0, `${ORIGIN}/signin`, { kind: 'captured', username: 'alice', password: 'pw-1' });
    expect(w.badges.get(7)).toBeUndefined();
    // Other frames, other pages and empty passwords are ignored.
    await w.bg.captured(7, 3, `${ORIGIN}/`, { username: 'a', password: 'b' });
    await w.bg.captured(7, 0, 'file:///x', { username: 'a', password: 'b' });
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'a', password: '' });
    await w.bg.captured(7, 0, `${ORIGIN}/`, null);
    expect(w.session.size).toBe(0);
    await w.bg.captured(7, 0, `${ORIGIN}/signin`, { username: 'alice', password: 'changed' });
    expect(w.badges.get(7)).toBe('1');
    const s = await w.state();
    expect(s.pending).toEqual({ origin: ORIGIN, username: 'alice', existing: 'v:1' });
    expect(await w.bg.popup({ kind: 'update', id: 'v:1' })).toEqual({ ok: true });
    expect(w.app.requests.at(-1)).toEqual({ op: 'update', origin: ORIGIN, id: 'v:1', password: 'changed' });
    expect(w.badges.get(7)).toBe('');
    expect(err(await w.bg.popup({ kind: 'update', id: 'v:1' }))).toBe('nothing');
    // A new login with a title, then one without (the host is the title).
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'bob', password: 'b0b' });
    expect((await w.state()).pending?.existing).toBeNull();
    expect(await w.bg.popup({ kind: 'save', title: ' Bob ' })).toEqual({ ok: true });
    expect(w.app.requests.at(-1)).toEqual({ op: 'save', origin: ORIGIN, title: 'Bob', username: 'bob', password: 'b0b' });
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'carol', password: 'c' });
    await w.bg.popup({ kind: 'save', title: '' });
    expect(w.app.requests.at(-1)).toMatchObject({ op: 'save', title: 'login.example.org' });
    expect(err(await w.bg.popup({ kind: 'save', title: '' }))).toBe('nothing');
    // Dismiss, and a capture that is too old.
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'dave', password: 'd' });
    expect(await w.bg.popup({ kind: 'dismiss' })).toEqual({ ok: true });
    expect((await w.state()).pending).toBeNull();
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'erin', password: 'e' });
    w.now += 5 * 60_000 + 1;
    expect((await w.state()).pending).toBeNull();
    // After two minutes the filled password is offered again.
    w.now += 2 * 60_000;
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'alice', password: 'pw-1' });
    expect(w.badges.get(7)).toBe('1');
  });

  it('takes the values of the page on request', async () => {
    await w.pair();
    expect(err(await w.bg.popup({ kind: 'capture' }))).toBe('no-field');
    input('#u').value = 'frank';
    input('#p').value = 'f';
    expect(await w.bg.popup({ kind: 'capture' })).toEqual({ ok: true });
    expect((await w.state()).pending).toMatchObject({ username: 'frank' });
  });

  it('reports locked, missing and unpaired apps and reopens a broken session', async () => {
    await w.pair();
    w.mode = 'locked';
    expect((await w.state()).status).toBe('locked');
    w.mode = 'no-app';
    expect((await w.state()).status).toBe('no-app');
    w.mode = 'serve';
    expect((await w.state()).status).toBe('ok');
    // The session's pipe breaks: the next call opens a new one.
    w.pipes.at(-1)!.ext.receive = () => Promise.reject(new AppError('closed'));
    expect((await w.state()).status).toBe('ok');
    // An answer "locked" inside a session, then an unknown error.
    w.app.answers.set('candidates', 'locked');
    expect((await w.state()).status).toBe('locked');
    w.app.answers.set('candidates', 'unknown');
    expect((await w.state()).status).toBe('error');
    // The app no longer knows the pairing: it is forgotten.
    w.app.id = random(16);
    w.pipes.at(-1)!.ext.receive = () => Promise.reject(new AppError('closed'));
    w.app.answers.set('candidates', 'unknown');
    expect(await w.state()).toMatchObject({ paired: false, status: 'unpaired' });
    expect(w.pairing).toBeNull();
  });

  it('never sends a write twice when its answer is lost', async () => {
    await w.pair();
    expect((await w.state()).status).toBe('ok');
    // The app writes, but the answer never arrives: no second save (it would duplicate the item); the capture stays
    // so that the user sees it and decides.
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'bob', password: 'b0b' });
    for (const [kind, op] of [['save', 'save'], ['update', 'update']] as const) {
      const pipe = w.pipes.at(-1)!;
      const ext = { ...pipe.ext };
      pipe.ext.receive = async () => {
        await ext.receive();
        throw new AppError('closed');
      };
      const before = w.app.requests.filter((r) => r['op'] === op).length;
      const r = kind === 'save' ? await w.bg.popup({ kind, title: 'Bob' }) : await w.bg.popup({ kind, id: 'v:1' });
      expect(err(r)).toBe('closed');
      expect(w.app.requests.filter((q) => q['op'] === op).length).toBe(before + 1);
      expect((await w.state()).pending).toMatchObject({ username: 'bob' });
    }
    // The broken session was dropped: the next write goes through a new one.
    expect(await w.bg.popup({ kind: 'save', title: 'Bob' })).toEqual({ ok: true });
    expect(w.app.requests.filter((r) => r['op'] === 'save').length).toBe(2);
  });

  it('works without a tab, on pages without a web origin and unpairs', async () => {
    await w.pair();
    w.tab = { id: 8, url: 'about:blank' };
    expect(await w.state()).toMatchObject({ status: 'ok', site: null, candidates: [] });
    for (const r of [{ kind: 'fill', id: 'v', allowTarget: null }, { kind: 'totp', id: 'v' }, { kind: 'capture' }] as const) {
      expect(err(await w.bg.popup(r))).toBe('no-site');
    }
    w.tab = null;
    expect(await w.state()).toMatchObject({ site: null });
    expect(err(await w.bg.popup({ kind: 'dismiss' }))).toBe('no-tab');
    w.tab = { id: 7, url: ORIGIN };
    expect(await w.bg.popup({ kind: 'unpair' })).toEqual({ ok: true });
    expect(w.app.requests.at(-1)).toEqual({ op: 'unpair' });
    expect(w.pairing).toBeNull();
    expect(err(await w.bg.popup({ kind: 'unpair' }))).toBe('unpaired');
  });

  it('turns odd failures into a plain reason', async () => {
    await w.pair();
    w.api.activeTab = () => Promise.reject(new Error('Something Odd'));
    expect(err(await w.bg.popup({ kind: 'state' }))).toBe('error');
    w.api.activeTab = () => Promise.reject(new TypeError('x'));
    expect(err(await w.bg.popup({ kind: 'dismiss' }))).toBe('x');
    w.api.activeTab = () => Promise.reject(Object.assign(new Error('Not A Word'), { name: 'X' }));
    expect(err(await w.bg.popup({ kind: 'dismiss' }))).toBe('error');
  });
});
