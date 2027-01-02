import { describe, expect, it } from 'vitest';
import { FakeApp, Pipe } from '../test/fake-app';
import { random, subtle } from '../test/helpers';
import { b64, utf8 } from './bytes';
import { AppError, type Channel } from './channel';
import { CryptoError, generateKeyPair, seal, sessionKeys, shared } from './crypto';
import { AnswerError, candidates } from './inner';
import { PairingError, startPairing } from './pairing';
import { Session } from './session';

const caller = 'symbolon@symbolon.space';

async function paired() {
  const app = new FakeApp();
  const pipe = new Pipe();
  const appSide = app.pair(pipe, caller);
  const pending = await startPairing(subtle, random, caller, pipe.ext);
  await appSide;
  const pairing = await pending.finish(app.codeA);
  return { app, pairing };
}

/** A subtle that remembers the raw keys it is given (the caller's own arrays, so a wipe shows). */
function spy(): { spied: SubtleCrypto; raw: Uint8Array[] } {
  const raw: Uint8Array[] = [];
  const importKey = ((format: 'raw', key: Uint8Array<ArrayBuffer>, ...rest: [AlgorithmIdentifier, boolean, KeyUsage[]]) => {
    raw.push(key);
    return subtle.importKey(format, key, ...rest);
  }) as SubtleCrypto['importKey'];
  return { spied: new Proxy(subtle, { get: (t, k) => (k === 'importKey' ? importKey : (t[k as keyof SubtleCrypto] as () => unknown).bind(t)) }), raw };
}
const wiped = (raw: Uint8Array[]): boolean => raw.every((k) => k.every((x) => x === 0));

describe('pairing', () => {
  it('completes with the code the app shows and keeps the key non-extractable', async () => {
    const { pairing } = await paired();
    expect(pairing.key.extractable).toBe(false);
    expect(pairing.id.length).toBe(16);
  });

  it('allows three tries of code_a, then fails for good', async () => {
    const app = new FakeApp();
    const pipe = new Pipe();
    const appSide = app.pair(pipe, caller);
    const pending = await startPairing(subtle, random, caller, pipe.ext);
    await appSide;
    expect(pending.codeE).toMatch(/^\d{8}$/);
    await expect(pending.finish('000000x')).rejects.toEqual(new PairingError('code'));
    await expect(pending.finish('000000y')).rejects.toEqual(new PairingError('code'));
    await expect(pending.finish('000000z')).rejects.toEqual(new PairingError('confirm'));
    await expect(pending.finish(app.codeA)).rejects.toEqual(new PairingError('confirm'));
  });

  it('refuses a pair-done that does not verify (a squatter without the app)', async () => {
    const pipe = new Pipe();
    const pending = startPairing(subtle, random, caller, pipe.ext);
    await pipe.takeFromExt();
    const a = await generateKeyPair(subtle);
    pipe.sendToExt({ t: 'pair-keys', pk: b64(a.publicKey), nonce: b64(random(32)) });
    const p = await pending;
    await pipe.takeFromExt();
    pipe.sendToExt({ t: 'pair-done', id: b64(random(16)), mac: b64(random(32)) });
    await expect(p.finish('123456')).rejects.toEqual(new PairingError('confirm'));
  });

  it('wipes the raw pairing key after success, a wrong confirmation and the third wrong code', async () => {
    const run = async (codes: ((app: FakeApp) => string)[], confirm = true): Promise<Uint8Array[]> => {
      const { spied, raw } = spy();
      const app = new FakeApp();
      const pipe = new Pipe();
      const appSide = app.pair(pipe, caller);
      const ext: Channel = { ...pipe.ext, receive: async () => {
        const m = await pipe.ext.receive();
        return m.t === 'pair-done' && !confirm ? { ...m, mac: random(32) } : m;
      } };
      const pending = await startPairing(spied, random, caller, ext);
      await appSide;
      raw.length = 0; // from here only K_pair is imported: for the MAC and for the stored key
      for (const code of codes) {
        await pending.finish(code(app)).catch(() => undefined);
      }
      expect(raw.length).toBeGreaterThan(0);
      return raw;
    };
    expect(wiped(await run([(a) => a.codeA]))).toBe(true);
    expect(wiped(await run([(a) => a.codeA], false))).toBe(true);
    expect(wiped(await run([() => 'x', () => 'x']))).toBe(false);
    expect(wiped(await run([() => 'x', () => 'x', () => 'x']))).toBe(true);
  });

  it('reports the app refusing, a denial and a small-order key', async () => {
    const pipe = new Pipe();
    const pending = startPairing(subtle, random, caller, pipe.ext);
    await pipe.takeFromExt();
    pipe.sendToExt({ t: 'error', code: 'busy' });
    await expect(pending).rejects.toEqual(new AppError('busy'));

    const app = new FakeApp();
    const pipe2 = new Pipe();
    const appSide = app.pair(pipe2, caller, () => 'wrong');
    const p2 = await startPairing(subtle, random, caller, pipe2.ext);
    await appSide;
    await expect(p2.finish('1')).rejects.toEqual(new AppError('denied'));

    const pipe3 = new Pipe();
    const p3 = startPairing(subtle, random, caller, pipe3.ext);
    await pipe3.takeFromExt();
    pipe3.sendToExt({ t: 'pair-keys', pk: b64(new Uint8Array(32)), nonce: b64(random(32)) });
    await expect(p3).rejects.toBeInstanceOf(CryptoError);

    const pipe4 = new Pipe();
    const p4 = startPairing(subtle, random, caller, pipe4.ext);
    await pipe4.takeFromExt();
    pipe4.sendToExt({ t: 'hello-ok', nonce: b64(random(32)) });
    await expect(p4).rejects.toEqual(new AppError('invalid'));
    const k = await generateKeyPair(subtle);
    await expect(shared(subtle, k.privateKey, new Uint8Array(31))).rejects.toBeInstanceOf(CryptoError);
  });
});

describe('session', () => {
  it('sends requests in order and reads the answers', async () => {
    const { app, pairing } = await paired();
    app.answers.set('candidates', { items: [{ id: 'v:i', title: 'Mail', username: 'alice', totp: false }], passkey: false, verifies: false });
    app.answers.set('login', 'not-found');
    const pipe = new Pipe();
    const served = app.serve(pipe, caller, 3);
    const s = await Session.open(subtle, random, pipe.ext, pairing, caller);
    const [a, b] = await Promise.all([s.call({ op: 'candidates', origin: 'https://example.org' }), s.call({ op: 'status' })]);
    expect(candidates(a).items).toHaveLength(1);
    expect(b).toEqual({});
    await expect(s.call({ op: 'login', origin: 'https://example.org', id: 'x' })).rejects.toEqual(new AnswerError('not-found'));
    await served;
    expect(app.requests.map((r) => r['op'])).toEqual(['candidates', 'status', 'login']);
    s.close();
    expect(pipe.closed).toBe(true);
  });

  it('and the pairing use no extractable secret key', async () => {
    const keys: CryptoKey[] = [];
    const watched = new Proxy(subtle, { get: (t, k) => async (...args: unknown[]) => {
      const out = await (t[k as keyof SubtleCrypto] as (...a: unknown[]) => Promise<unknown>).apply(t, args);
      if (k === 'importKey' || k === 'generateKey') {
        keys.push(k === 'importKey' ? (out as CryptoKey) : (out as CryptoKeyPair).privateKey);
      }
      return out;
    } });
    const app = new FakeApp();
    app.answers.set('status', {});
    const first = new Pipe();
    const appSide = app.pair(first, caller);
    const pending = await startPairing(watched, random, caller, first.ext);
    await appSide;
    const pairing = await pending.finish(app.codeA);
    const pipe = new Pipe();
    void app.serve(pipe, caller, 1);
    await (await Session.open(watched, random, pipe.ext, pairing, caller)).call({ op: 'status' });
    expect(new Set(keys.map((k) => k.algorithm.name))).toEqual(new Set(['X25519', 'HKDF', 'HMAC', 'AES-GCM']));
    expect(keys.filter((k) => k.type !== 'public' && k.extractable)).toEqual([]);
  });

  it('wipes both keys when it closes', async () => {
    const { app, pairing } = await paired();
    app.answers.set('status', {});
    const { spied, raw } = spy();
    const pipe = new Pipe();
    void app.serve(pipe, caller, 1);
    const s = await Session.open(spied, random, pipe.ext, pairing, caller);
    await s.call({ op: 'status' });
    const keys = raw.filter((k) => k.length === 32);
    expect(keys.length).toBeGreaterThanOrEqual(2);
    s.close();
    // The AES keys of single boxes are copies; the two session keys are imported first for each box.
    expect(wiped([keys[0]!])).toBe(true);
    expect(keys.filter((k) => wiped([k])).length).toBe(2);
  });

  it('refuses an answer that is not valid UTF-8', async () => {
    const { pairing } = await paired();
    const pipe = new Pipe();
    const opening = Session.open(subtle, random, pipe.ext, pairing, caller);
    const hello = await pipe.takeFromExt();
    const nonce = random(32);
    pipe.sendToExt({ t: 'hello-ok', nonce: b64(nonce) });
    const s = await opening;
    const ne = Uint8Array.from(atob((hello['nonce'] as string).replace(/-/g, '+').replace(/_/g, '/')), (x) => x.charCodeAt(0));
    const keys = await sessionKeys(subtle, pairing.key, pairing.id, caller, ne, nonce);
    const text = new Uint8Array([...utf8('{"ok":{"x":"'), 0xff, ...utf8('"}}')]);
    const answer = s.call({ op: 'status' });
    await pipe.takeFromExt();
    pipe.sendToExt({ t: 'res', c: 1, box: b64(await seal(subtle, keys.a2e, 'response', pairing.id, 1, text, random)) });
    await expect(answer).rejects.toThrow('protocol: answer does not open');
  });

  it('refuses answers of another counter or that do not open', async () => {
    const { pairing } = await paired();
    const pipe = new Pipe();
    const opening = Session.open(subtle, random, pipe.ext, pairing, caller);
    await pipe.takeFromExt();
    pipe.sendToExt({ t: 'hello-ok', nonce: b64(random(32)) });
    const s = await opening;
    const first = s.call({ op: 'status' });
    await pipe.takeFromExt();
    pipe.sendToExt({ t: 'res', c: 2, box: b64(random(80)) });
    await expect(first).rejects.toEqual(new AppError('invalid'));
    const second = s.call({ op: 'status' });
    await pipe.takeFromExt();
    pipe.sendToExt({ t: 'res', c: 2, box: b64(random(80)) });
    await expect(second).rejects.toThrow('answer does not open');
  });

  it('reports an app that does not know the pairing', async () => {
    const { pairing } = await paired();
    const other = new FakeApp();
    const pipe = new Pipe();
    const served = other.serve(pipe, caller, 0);
    await expect(Session.open(subtle, random, pipe.ext, pairing, caller)).rejects.toEqual(new AppError('unpaired'));
    await served;
  });

  it('runs a queued request after a failed one', async () => {
    const { pairing } = await paired();
    let n = 0;
    const ch: Channel = {
      send: () => undefined,
      receive: () => (n++ === 0 ? Promise.resolve({ t: 'hello-ok', nonce: random(32) }) : Promise.reject(new AppError('closed'))),
      close: () => undefined,
      closed: false,
    };
    const s = await Session.open(subtle, random, ch, pairing, caller);
    const a = s.call({ op: 'status' });
    const b = s.call({ op: 'status' });
    await expect(a).rejects.toEqual(new AppError('closed'));
    await expect(b).rejects.toEqual(new AppError('closed'));
  });
});
