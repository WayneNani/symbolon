import { describe, expect, it } from 'vitest';
import { FakeApp, Pipe } from '../test/fake-app';
import { random, subtle } from '../test/helpers';
import { b64 } from './bytes';
import { AppError, type Channel } from './channel';
import { CryptoError, generateKeyPair, shared } from './crypto';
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
    await expect(pending.finish('000000z')).rejects.toEqual(new PairingError('code'));
    await expect(pending.finish(app.codeA)).rejects.toEqual(new PairingError('code'));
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
    app.answers.set('candidates', { items: [{ id: 'v:i', title: 'Mail', username: 'alice', totp: false }] });
    app.answers.set('login', 'not-found');
    const pipe = new Pipe();
    const served = app.serve(pipe, caller, 3);
    const s = await Session.open(subtle, random, pipe.ext, pairing, caller);
    const [a, b] = await Promise.all([s.call({ op: 'candidates', origin: 'https://example.org' }), s.call({ op: 'status' })]);
    expect(candidates(a)).toHaveLength(1);
    expect(b).toEqual({});
    await expect(s.call({ op: 'login', origin: 'https://example.org', id: 'x' })).rejects.toEqual(new AnswerError('not-found'));
    await served;
    expect(app.requests.map((r) => r['op'])).toEqual(['candidates', 'status', 'login']);
    s.close();
    expect(pipe.closed).toBe(true);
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
    };
    const s = await Session.open(subtle, random, ch, pairing, caller);
    const a = s.call({ op: 'status' });
    const b = s.call({ op: 'status' });
    await expect(a).rejects.toEqual(new AppError('closed'));
    await expect(b).rejects.toEqual(new AppError('closed'));
  });
});
