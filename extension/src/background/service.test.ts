import { beforeEach, describe, expect, it } from 'vitest';
import { AppError } from '../protocol/channel';
import { Pipe } from '../test/fake-app';
import { random } from '../test/helpers';
import { load } from '../test/layout';
import { ORIGIN, World } from '../test/world';
import type { PopupAnswer } from './service';

const input = (sel: string) => document.querySelector<HTMLInputElement>(sel)!;
const err = (a: PopupAnswer) => (a.ok ? null : a.error);

let w: World;
beforeEach(() => {
  w = new World();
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
    expect(await w.bg.popup({ kind: 'totp', id: 'v:1', allowTarget: null })).toEqual({ ok: true, result: 'filled', code: '123456' });
    expect(input('#otp').value).toBe('123456');
    w.app.answers.set('login', 'not-found');
    expect(err(await w.bg.popup({ kind: 'fill', id: 'x', allowTarget: null }))).toBe('not-found');
  });

  it('BX-43, BX-48: says how passkeys stand on the page and remembers whether the lock verifies', async () => {
    await w.pair();
    expect((await w.state()).passkeys).toEqual({ on: false, stored: false, verifies: true });
    expect(w.verifies).toBe(true);
    w.granted.add('login.example.org');
    w.app.answers.set('candidates', { items: [], passkey: true, verifies: false });
    expect((await w.state()).passkeys).toEqual({ on: true, stored: true, verifies: false });
    expect(w.verifies).toBe(false);
    w.tab = { id: 7, url: 'http://login.example.org/' };
    expect((await w.state()).passkeys).toBeNull();
  });

  it('fills a code into a form of another target only after its confirmation, and hands it to the popup anyway', async () => {
    await w.pair();
    load('<form action="https://verify.example.net/"><input id="otp" autocomplete="one-time-code" data-rect="0 0 100 20"></form>');
    expect((await w.state()).form).toMatchObject({ target: null, blocked: false, code: { target: 'https://verify.example.net', blocked: false } });
    expect(await w.bg.popup({ kind: 'totp', id: 'v:1', allowTarget: null })).toEqual({ ok: true, result: 'target', code: '123456' });
    expect(input('#otp').value).toBe('');
    expect(await w.bg.popup({ kind: 'totp', id: 'v:1', allowTarget: 'https://verify.example.net' })).toEqual({ ok: true, result: 'filled', code: '123456' });
    expect(input('#otp').value).toBe('123456');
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
    await w.bg.popup({ kind: 'save', title: ' ' });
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
    for (const r of [{ kind: 'fill', id: 'v', allowTarget: null }, { kind: 'totp', id: 'v', allowTarget: null }, { kind: 'capture' }] as const) {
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

  it('shows the status of the app and can unpair on a page that takes no script', async () => {
    await w.pair();
    // The browser keeps scripts off its own pages, its extension store and error pages, also under an https address.
    const refuse = () => Promise.reject(new Error('The extensions gallery cannot be scripted.'));
    const api = { ...w.api };
    for (const page of [{ inject: refuse }, { toTab: refuse }, { toTab: () => Promise.resolve(undefined) }]) {
      Object.assign(w.api, api, page);
      expect(await w.state()).toEqual({ paired: true, status: 'ok', site: null, form: null, candidates: [], passkeys: null, pending: null, pairCode: null });
      expect(w.app.requests.at(-1)).toEqual({ op: 'status' });
    }
    expect(w.app.requests.some((r) => r['op'] === 'candidates')).toBe(false);
    expect(await w.bg.popup({ kind: 'unpair' })).toEqual({ ok: true });
    expect(w.pairing).toBeNull();
  });

  it('asks the app for its status where there is nothing to fill', async () => {
    await w.pair();
    for (const tab of [null, { id: 8, url: undefined }, { id: 8, url: 'chrome://settings/' }, { id: 8, url: 'about:addons' }]) {
      w.tab = tab;
      w.mode = 'serve';
      w.app.answers.set('status', {});
      expect(await w.state()).toMatchObject({ paired: true, status: 'ok', site: null });
      w.app.answers.set('status', 'locked');
      expect(await w.state()).toMatchObject({ paired: true, status: 'locked', site: null });
      w.pipes.at(-1)!.ext.receive = () => Promise.reject(new AppError('closed'));
      w.mode = 'no-app';
      expect(await w.state()).toMatchObject({ paired: true, status: 'no-app', site: null });
    }
    expect(w.injected).toBe(0);
    // The app no longer knows the pairing: it is forgotten here as well.
    w.mode = 'serve';
    w.app.id = random(16);
    expect(await w.state()).toMatchObject({ paired: false, status: 'unpaired', site: null });
    expect(w.pairing).toBeNull();
  });

  it('keeps the popup usable when the app locks between two requests of the state', async () => {
    await w.pair();
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'bob', password: 'b0b' });
    const get = w.app.answers.get.bind(w.app.answers);
    let asked = 0;
    w.app.answers.get = (op) => (op === 'candidates' && ++asked === 2 ? 'locked' : get(op));
    expect(await w.state()).toMatchObject({ paired: true, status: 'locked', pending: { username: 'bob', existing: null } });
  });

  it('leaves the page alone while the extension is not paired', async () => {
    expect(await w.state()).toMatchObject({ paired: false, status: 'unpaired', form: null });
    expect(w.injected).toBe(0);
    expect(w.pipes).toHaveLength(0);
  });

  it('ignores a submit without both texts', async () => {
    for (const values of [{ password: 'x' }, { username: 1, password: 'x' }, { username: 'a' }, { username: 'a', password: 2 }]) {
      await w.bg.captured(7, 0, `${ORIGIN}/`, values);
    }
    expect(w.session.size).toBe(0);
  });

  it('offers to save the password of a fill that did not happen', async () => {
    await w.pair();
    w.pageOrigin = 'https://other.example';
    expect(await w.bg.popup({ kind: 'fill', id: 'v:1', allowTarget: null })).toEqual({ ok: true, result: 'origin' });
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'alice', password: 'pw-1' });
    expect(w.badges.get(7)).toBe('1');
  });

  it('offers a filled password again after exactly two minutes', async () => {
    await w.pair();
    await w.bg.popup({ kind: 'fill', id: 'v:1', allowTarget: null });
    w.now += 2 * 60_000 - 1;
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'alice', password: 'pw-1' });
    expect(w.session.size).toBe(0);
    w.now += 1;
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'alice', password: 'pw-1' });
    expect(w.session.size).toBe(1);
  });

  it('keeps a pairing open after a wrong code and ends it with its channel otherwise', async () => {
    w.mode = 'pair';
    const start = await w.bg.popup({ kind: 'pair-start' });
    await w.appPairing;
    const first = w.pipes.at(-1)!;
    expect(err(await w.bg.popup({ kind: 'pair-finish', code: 'x' }))).toBe('pairing-code');
    expect(first.closed).toBe(false);
    expect(start).toEqual({ ok: true, code: (await w.state()).pairCode }); // for a popup opened again
    expect(await w.bg.popup({ kind: 'pair-finish', code: w.app.codeA })).toEqual({ ok: true });
    expect(first.closed).toBe(true);
    // A pairing whose result cannot be stored is over: a second try finds none.
    w.pairing = null;
    await w.bg.popup({ kind: 'pair-start' });
    await w.appPairing;
    w.store.save = () => Promise.reject(new Error('full'));
    expect(err(await w.bg.popup({ kind: 'pair-finish', code: w.app.codeA }))).toBe('full');
    expect(w.pipes.at(-1)!.closed).toBe(true);
    expect(err(await w.bg.popup({ kind: 'pair-finish', code: w.app.codeA }))).toBe('no-pairing');
    expect((await w.state()).pairCode).toBeNull();
    // Three wrong codes end it as well.
    await w.bg.popup({ kind: 'pair-start' });
    await w.appPairing;
    for (const want of ['pairing-code', 'pairing-code', 'pairing-confirm', 'no-pairing']) {
      expect(err(await w.bg.popup({ kind: 'pair-finish', code: 'x' }))).toBe(want);
    }
    expect((await w.state()).pairCode).toBeNull();
    // The app denied it or went away: the popup offers a new start.
    await w.bg.popup({ kind: 'pair-start' });
    w.pipes.at(-1)!.ext.close();
    expect((await w.state()).pairCode).toBeNull();
  });

  it('ends a pairing whose confirmation does not verify, at once', async () => {
    w.mode = 'pair';
    w.bg = w.background(() => {
      const ch = w.channel();
      return { ...ch, receive: async () => {
        const m = await ch.receive();
        return m.t === 'pair-done' ? { ...m, mac: random(32) } : m;
      } };
    });
    await w.bg.popup({ kind: 'pair-start' });
    await w.appPairing;
    expect(err(await w.bg.popup({ kind: 'pair-finish', code: w.app.codeA }))).toBe('pairing-confirm');
    expect(w.pipes.at(-1)!.closed).toBe(true);
    expect(err(await w.bg.popup({ kind: 'pair-finish', code: w.app.codeA }))).toBe('no-pairing');
    expect(w.pairing).toBeNull();
  });

  it('keeps showing a waiting login while the app is locked', async () => {
    await w.pair();
    await w.bg.captured(7, 0, `${ORIGIN}/`, { username: 'bob', password: 'b0b' });
    w.app.answers.set('candidates', 'locked');
    expect(await w.state()).toMatchObject({ status: 'locked', pending: { username: 'bob', existing: null } });
  });

  it('closes the channel of a pairing or session that does not start and the session of an old pairing', async () => {
    const refuse = (): Pipe => {
      const pipe = new Pipe();
      pipe.sendToExt({ t: 'error', code: 'busy' });
      w.pipes.push(pipe);
      return pipe;
    };
    const normal = w.channel;
    w.bg = w.background(() => (w.mode === 'no-app' ? refuse().ext : normal()));
    w.mode = 'no-app';
    expect(err(await w.bg.popup({ kind: 'pair-start' }))).toBe('busy');
    expect(w.pipes.at(-1)!.closed).toBe(true);
    await w.pair();
    w.mode = 'no-app';
    expect((await w.state()).status).toBe('error');
    expect(w.pipes.at(-1)!.closed).toBe(true);
    w.mode = 'serve';
    expect((await w.state()).status).toBe('ok');
    const old = w.pipes.at(-1)!;
    expect(old.closed).toBe(false);
    await w.pair();
    expect(old.closed).toBe(true);
  });

  it('sends a read twice at most and only for a broken session, never for an answer with an error', async () => {
    await w.pair();
    const before = w.pipes.length;
    w.app.answers.set('candidates', 'rate');
    await w.state();
    await w.state();
    expect(w.pipes).toHaveLength(before + 1); // one session for both: the error was an answer
    let served = 0;
    w.bg = w.background(() => {
      served++;
      const ch = w.channel();
      let answers = 0;
      return { ...ch, receive: () => (answers++ === 0 ? ch.receive() : Promise.reject(new AppError('closed'))) };
    });
    expect((await w.state()).status).toBe('no-app');
    expect(served).toBe(2);
  });

  it('turns odd failures into a plain reason', async () => {
    await w.pair();
    w.api.activeTab = () => Promise.reject(new Error('Something Odd'));
    expect(err(await w.bg.popup({ kind: 'state' }))).toBe('error');
    w.api.activeTab = () => Promise.reject(new TypeError('x'));
    expect(err(await w.bg.popup({ kind: 'dismiss' }))).toBe('x');
    w.api.activeTab = () => Promise.reject(new Error('no-tab: pw-1'));
    expect(err(await w.bg.popup({ kind: 'dismiss' }))).toBe('error');
    w.api.activeTab = () => Promise.reject(Object.assign(new Error('Not A Word'), { name: 'X' }));
    expect(err(await w.bg.popup({ kind: 'dismiss' }))).toBe('error');
  });
});
