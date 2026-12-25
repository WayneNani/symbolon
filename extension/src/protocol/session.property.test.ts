/**
 * Properties of the pairing, the boxes and the session (spec/14 §3, §4) against an attacker between the extension
 * and the app: whatever the host changes, replays or reorders, an answer is the app's answer to this request or none.
 */
import { describe, expect, it } from 'vitest';
import { PortChannel } from '../background/native';
import type { Port } from '../background/api';
import { FakeApp, Pipe } from '../test/fake-app';
import { random, subtle } from '../test/helpers';
import { bytes, fc, scaled } from '../test/property';
import { b64, unb64, utf8, type Bytes } from './bytes';
import { AppError } from './channel';
import { codes, commit, CryptoError, open, seal, sessionKeys, transcript } from './crypto';
import type { Request } from './inner';
import { PairingError, startPairing } from './pairing';
import { Session } from './session';
import { ProtocolError } from './wire';

const caller = 'symbolon@symbolon.space';
const dir = fc.constantFrom('request' as const, 'response' as const);

function flipped(b: Bytes, at: number, mask: number): Bytes {
  const out = b.slice();
  out[at % out.length]! ^= mask;
  return out;
}

describe('session box (properties)', () => {
  it('opens only unchanged and only with its key, direction, pairing and counter', async () => {
    const counter = fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER - 1 });
    await fc.assert(
      fc.asyncProperty(bytes(32), bytes(16), dir, counter, bytes(0, 100), fc.nat(), fc.integer({ min: 1, max: 255 }), async (key, id, d, c, pt, at, mask) => {
        const box = await seal(subtle, key, d, id, c, pt, random);
        expect(await open(subtle, key, d, id, c, box)).toEqual(pt);
        const other = d === 'request' ? 'response' : 'request';
        const attempts = [
          open(subtle, key, d, id, c, flipped(box, at, mask)),
          open(subtle, key, d, id, c, box.slice(0, at % box.length)),
          open(subtle, key, d, id, c, new Uint8Array([...box, mask])),
          open(subtle, flipped(key, at, mask), d, id, c, box),
          open(subtle, key, d, flipped(id, at, mask), c, box),
          open(subtle, key, d, id, c + 1, box),
          open(subtle, key, other, id, c, box),
        ];
        for (const r of await Promise.allSettled(attempts)) {
          expect(r.status === 'rejected' && r.reason instanceof CryptoError).toBe(true);
        }
      }),
      scaled(0.5),
    );
  });

  it('derives keys that differ with every input and per direction', async () => {
    await fc.assert(
      fc.asyncProperty(bytes(32), bytes(16), fc.string({ minLength: 1 }), bytes(32), bytes(32), fc.nat(), fc.integer({ min: 1, max: 255 }), async (key, id, who, ne, na, at, mask) => {
        const all = await Promise.all([
          sessionKeys(subtle, key, id, who, ne, na),
          sessionKeys(subtle, flipped(key, at, mask), id, who, ne, na),
          sessionKeys(subtle, key, flipped(id, at, mask), who, ne, na),
          sessionKeys(subtle, key, id, `${who}x`, ne, na),
          sessionKeys(subtle, key, id, who, flipped(ne, at, mask), na),
          sessionKeys(subtle, key, id, who, ne, flipped(na, at, mask)),
        ]);
        expect(new Set(all.flatMap((k) => [b64(k.e2a), b64(k.a2e)])).size).toBe(12);
      }),
      scaled(0.3),
    );
  });
});

describe('pairing (properties)', () => {
  it('binds the codes to every value both sides saw', async () => {
    await fc.assert(
      fc.asyncProperty(fc.string(), bytes(32), bytes(32), bytes(32), bytes(32), fc.nat(), fc.integer({ min: 1, max: 255 }), async (who, aPk, na, ePk, ne, at, mask) => {
        const c = await commit(subtle, ePk, ne);
        const th = await transcript(subtle, who, c, aPk, na, ePk, ne);
        const got = await codes(subtle, th);
        expect(got.codeE).toMatch(/^\d{8}$/);
        expect(got.codeA).toMatch(/^\d{6}$/);
        const f = (b: Bytes) => flipped(b, at, mask);
        const others = await Promise.all([
          transcript(subtle, `${who} `, c, aPk, na, ePk, ne),
          transcript(subtle, who, f(c), aPk, na, ePk, ne),
          transcript(subtle, who, c, f(aPk), na, ePk, ne),
          transcript(subtle, who, c, aPk, f(na), ePk, ne),
          transcript(subtle, who, c, aPk, na, f(ePk), ne),
          transcript(subtle, who, c, aPk, na, ePk, f(ne)),
        ]);
        expect(new Set([th, ...others].map(b64)).size).toBe(7);
        expect(b64(await commit(subtle, f(ePk), ne))).not.toBe(b64(c));
        expect(b64(await commit(subtle, ePk, f(ne)))).not.toBe(b64(c));
      }),
      scaled(0.3),
    );
  });

  it('completes only with the code of the app, within three tries', async () => {
    // Typed codes relative to the right one: spaces do not matter, anything else does.
    const right = fc.constantFrom((a: string) => a, (a: string) => `${a.slice(0, 3)} ${a.slice(3)}`, (a: string) => ` ${a}\n`);
    const wrong = fc.oneof(
      fc.constantFrom((a: string) => a.slice(1), (a: string) => `${a}0`, (a: string) => `0${a}`, () => '', (a: string) => a.split('').reverse().join('x')),
      fc.string().map((s) => () => s),
    );
    await fc.assert(
      fc.asyncProperty(fc.array(wrong, { maxLength: 4 }), right, async (before, last) => {
        const app = new FakeApp();
        const pipe = new Pipe();
        const appSide = app.pair(pipe, caller);
        const pending = await startPairing(subtle, random, caller, pipe.ext);
        await appSide;
        for (const [i, f] of [...before, last].entries()) {
          const code = f(app.codeA);
          const accepted = i < 3 && code.replace(/\s/g, '') === app.codeA;
          if (accepted) {
            const p = await pending.finish(code);
            expect(p.id).toEqual(app.id);
            expect(p.key.extractable).toBe(false);
            return;
          }
          await expect(pending.finish(code)).rejects.toEqual(new PairingError(i < 2 ? 'code' : 'confirm'));
        }
      }),
      scaled(0.4),
    );
  });
});

/** What the host does with the answer to a request. */
const relay = fc.oneof(
  { weight: 4, arbitrary: fc.record({ kind: fc.constant('deliver' as const) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('replay' as const), of: fc.nat(5), renumber: fc.boolean() }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('flip' as const), at: fc.nat(), mask: fc.integer({ min: 1, max: 255 }) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('count' as const), by: fc.integer({ min: 1, max: 3 }) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('echo' as const) }) },
);

describe('session (properties)', () => {
  it('gives every request the answer of the app to this request, or none', async () => {
    let answered = 0;
    let refused = 0;
    await fc.assert(
      fc.asyncProperty(fc.array(fc.tuple(relay, fc.webUrl()), { minLength: 1, maxLength: 6 }), async (plan) => {
        const key = random(32);
        const id = random(16);
        const pipe = new Pipe();
        const opening = Session.open(subtle, random, pipe.ext, { id, key: await subtle.importKey('raw', key, 'HKDF', false, ['deriveBits']) }, caller);
        const hello = await pipe.takeFromExt();
        expect(hello['id']).toBe(b64(id));
        const na = random(32);
        pipe.sendToExt({ t: 'hello-ok', nonce: b64(na) });
        const keys = await sessionKeys(subtle, key, id, caller, unb64(hello['nonce'] as string)!, na);
        const session = await opening;

        const requests: Request[] = plan.map(([, url], i) => ({ op: 'login', origin: url, id: String(i) }));
        const results = Promise.allSettled(requests.map((r) => session.call(r)));
        const boxes: { c: number; box: Bytes }[] = [];
        for (const [i, [how]] of plan.entries()) {
          const req = await pipe.takeFromExt();
          const c = req['c'] as number;
          expect(c).toBe(i + 1); // one at a time, in order
          const box = unb64(req['box'] as string)!;
          expect(JSON.parse(new TextDecoder().decode(await open(subtle, keys.e2a, 'request', id, c, box)))).toEqual(requests[i]);
          const own = { c, box: await seal(subtle, keys.a2e, 'response', id, c, utf8(JSON.stringify({ ok: { answer: i } })), random) };
          boxes.push(own);
          const old = how.kind === 'replay' ? boxes[how.of % boxes.length]! : own;
          const sent = {
            deliver: own,
            replay: how.kind === 'replay' && how.renumber ? { c, box: old.box } : old,
            flip: how.kind === 'flip' ? { c, box: flipped(own.box, how.at, how.mask) } : own,
            count: how.kind === 'count' ? { c: c + how.by, box: own.box } : own,
            echo: { c, box },
          }[how.kind];
          pipe.sendToExt({ t: 'res', c: sent.c, box: b64(sent.box) });
        }
        for (const [i, r] of (await results).entries()) {
          const how = plan[i]![0];
          const honest = how.kind === 'deliver' || (how.kind === 'replay' && how.of % (i + 1) === i);
          if (honest) {
            answered++;
            expect(r).toEqual({ status: 'fulfilled', value: { answer: i } });
          } else {
            refused++;
            expect(r.status === 'rejected' && (r.reason instanceof AppError || r.reason instanceof ProtocolError)).toBe(true);
          }
        }
      }),
      scaled(0.4),
    );
    expect(Math.min(answered, refused)).toBeGreaterThan(0);
  });
});

describe('PortChannel (properties)', () => {
  it('hands over the messages of the app in order until the first bad one, a disconnect or close()', async () => {
    const event = fc.oneof(
      { weight: 5, arbitrary: fc.record({ do: fc.constant('good' as const), c: fc.integer({ min: 1 }) }) },
      { weight: 1, arbitrary: fc.record({ do: fc.constant('bad' as const), v: fc.jsonValue() }) },
      { weight: 4, arbitrary: fc.record({ do: fc.constant('receive' as const) }) },
      { weight: 1, arbitrary: fc.record({ do: fc.constant('send' as const) }) },
      { weight: 1, arbitrary: fc.record({ do: fc.constantFrom('close' as const, 'disconnect' as const) }) },
    );
    await fc.assert(
      fc.asyncProperty(fc.array(event, { maxLength: 15 }), async (events) => {
        let message: (m: unknown) => void = () => undefined;
        let disconnect: () => void = () => undefined;
        const sent: unknown[] = [];
        const port: Port = {
          postMessage: (m) => sent.push(m),
          onMessage: { addListener: (l) => (message = l) },
          onDisconnect: { addListener: (l) => (disconnect = l) },
          disconnect: () => undefined,
        };
        const ch = new PortChannel(port);
        const got: Promise<number | string>[] = [];
        const good: number[] = [];
        let heard = false;
        let end: string | null = null;
        let sends = 0;
        for (const e of events) {
          switch (e.do) {
            case 'good':
              message({ t: 'res', c: e.c, box: b64(new Uint8Array(61)) });
              heard = true;
              if (end === null) {
                good.push(e.c);
              }
              break;
            case 'bad':
              message(e.v);
              heard = true;
              end ??= 'ProtocolError';
              break;
            case 'receive':
              got.push(ch.receive().then((m) => (m.t === 'res' ? m.c : m.t), (x: unknown) => (x instanceof AppError ? x.code : (x as Error).name)));
              break;
            case 'send':
              ch.send({ t: 'hello', id: new Uint8Array(16), nonce: new Uint8Array(32) });
              sends += end === null ? 1 : 0;
              break;
            case 'close':
              ch.close();
              end ??= 'closed';
              break;
            case 'disconnect':
              disconnect();
              end ??= heard ? 'closed' : 'no-app';
              break;
          }
          expect(ch.closed).toBe(end !== null);
        }
        ch.close();
        const rest = end ?? 'closed';
        expect(await Promise.all(got)).toEqual(got.map((_, i) => good[i] ?? rest));
        expect(sent.length).toBe(sends);
      }),
      scaled(2),
    );
  });
});
