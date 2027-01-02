/** Random messages against the schema of spec/14 §5 and §6: from the native host nothing outside of it gets through. */
import { describe, expect, it } from 'vitest';
import { bytes, fc, scaled } from '../test/property';
import { b64, concat, equalBytes, len16, u64be, unb64 } from './bytes';
import { AnswerError, candidates, empty, login, parseAnswer, passkeyBegin, passkeyFinish, saved, totp, updated } from './inner';
import { decodeFromApp, encode, ProtocolError, type ToApp } from './wire';

/** base64url without padding by the platform, as an independent reference. */
function reference(b: Uint8Array): string {
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const url64 = Array.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_');

describe('bytes (properties)', () => {
  it('encodes base64url like the platform and decodes it back', () => {
    fc.assert(
      fc.property(bytes(0, 200), (b) => {
        expect(b64(b)).toBe(reference(b));
        expect(unb64(b64(b))).toEqual(b);
      }),
    );
  });

  it('accepts exactly one spelling of every byte string', () => {
    const almost = fc.string({ unit: fc.constantFrom(...url64), maxLength: 12 });
    const text = fc.oneof(almost, fc.string({ maxLength: 12 }), fc.tuple(almost, fc.constantFrom('=', '==', '+', '/', ' ', '\n', 'ä', '')).map(([a, b]) => a + b));
    fc.assert(
      fc.property(text, (s) => {
        const b = unb64(s);
        if (b !== null) {
          expect(reference(b)).toBe(s);
        } else {
          // Refused only what the platform would spell differently (or not read at all).
          let platform: string | null = null;
          try {
            platform = reference(Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)));
          } catch {
            // not base64
          }
          expect(platform).not.toBe(s);
        }
      }),
      scaled(5),
    );
  });

  it('frames fields so that different fields never give the same bytes', () => {
    fc.assert(
      fc.property(bytes(0, 400), bytes(0, 400), (a, b) => {
        const framed = concat(len16(a), len16(b));
        const n = (framed[0]! << 8) | framed[1]!;
        expect(n).toBe(a.length);
        expect(framed.slice(2, 2 + n)).toEqual(a);
        expect(framed.slice(4 + n)).toEqual(b);
      }),
    );
  });

  it('writes counters as eight bytes and compares byte strings like their values', () => {
    fc.assert(
      fc.property(fc.maxSafeNat(), (n) => {
        expect(u64be(n).length).toBe(8);
        expect(u64be(n).reduce((v, x) => v * 256n + BigInt(x), 0n)).toBe(BigInt(n));
      }),
    );
    fc.assert(
      fc.property(bytes(0, 6), bytes(0, 6), fc.nat(5), fc.integer({ min: 1, max: 255 }), (a, b, at, flip) => {
        expect(equalBytes(a, b)).toBe(reference(a) === reference(b));
        expect(equalBytes(a, a.slice())).toBe(true);
        const other = a.slice();
        if (at < other.length) {
          other[at]! ^= flip;
          expect(equalBytes(a, other)).toBe(false);
        }
        expect(equalBytes(a, concat(a, new Uint8Array(1)))).toBe(false);
        expect(equalBytes(concat(a, new Uint8Array(1)), a)).toBe(false);
      }),
    );
  });
});

type Json = Record<string, unknown>;
const enc = (min: number, max = min) => bytes(min, max).map(reference);
const code = fc.constantFrom('locked', 'unpaired', 'busy', 'rate', 'denied', 'invalid', 'no-app');
/** Every message the app may send (spec/14 §5). */
const fromApp: fc.Arbitrary<Json> = fc.oneof(
  fc.record({ t: fc.constant('pair-keys'), pk: enc(32), nonce: enc(32) }),
  fc.record({ t: fc.constant('pair-done'), id: enc(16), mac: enc(32) }),
  fc.record({ t: fc.constant('hello-ok'), nonce: enc(32) }),
  fc.record({ t: fc.constant('res'), c: fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER }), box: enc(61, 300) }),
  fc.record({ t: fc.constant('error'), code }),
);
const toApp: fc.Arbitrary<ToApp> = fc.oneof(
  fc.record({ t: fc.constant('pair-commit' as const), commit: bytes(32) }),
  fc.record({ t: fc.constant('pair-reveal' as const), pk: bytes(32), nonce: bytes(32) }),
  fc.record({ t: fc.constant('hello' as const), id: bytes(16), nonce: bytes(32) }),
  fc.constant({ t: 'wake' as const }),
  fc.record({ t: fc.constant('req' as const), c: fc.integer({ min: 1 }), box: bytes(61, 200) }),
);

/** What a decoded message says, written back as JSON. */
function written(m: Record<string, unknown>): Json {
  return Object.fromEntries(Object.entries(m).map(([k, v]) => [k, v instanceof Uint8Array ? reference(v) : v]));
}

/** Decodes, or null for a ProtocolError; any other exception fails the test. */
function decoded(v: unknown): Json | null {
  try {
    return written(decodeFromApp(v));
  } catch (error) {
    expect(error).toBeInstanceOf(ProtocolError);
    return null;
  }
}

describe('decodeFromApp (properties)', () => {
  it('reads every message of the app without losing or changing anything', () => {
    fc.assert(
      fc.property(fromApp, (m) => {
        expect(decoded(m)).toEqual(m);
      }),
    );
  });

  it('refuses a message with a missing, additional or renamed key or a value of another type', () => {
    const wrong = fc.oneof(fc.constantFrom(null, true, 0, -1, 1.5, '', [], {}), fc.string(), fc.jsonValue());
    fc.assert(
      fc.property(fromApp, fc.nat(3), fc.constantFrom('drop', 'add', 'rename', 'value'), fc.string(), wrong, (m, at, how, name, value) => {
        const keys = Object.keys(m).filter((k) => k !== 't');
        const key = keys[at % keys.length]!;
        const { [key]: old, ...rest } = m;
        fc.pre(!Object.hasOwn(m, name));
        const changed = { drop: rest, add: Object.fromEntries([...Object.entries(m), [name, value]]), rename: Object.fromEntries([...Object.entries(rest), [name, old]]), value: { ...m, [key]: value } }[how];
        const got = decoded(changed);
        // A random value can be a valid one; then it must come out as it went in.
        expect(got === null || (how === 'value' && JSON.stringify(got[key]) === JSON.stringify(value))).toBe(true);
      }),
      scaled(3),
    );
  });

  it('refuses byte strings of another length, however they are spelled', () => {
    const sizes: Record<string, number> = { pk: 32, nonce: 32, id: 16, mac: 32 };
    fc.assert(
      fc.property(fromApp, bytes(0, 80), (m, b) => {
        for (const key of Object.keys(m).filter((k) => k in sizes)) {
          expect(decoded({ ...m, [key]: reference(b) }) === null).toBe(b.length !== sizes[key]);
        }
        if (m['t'] === 'res') {
          expect(decoded({ ...m, box: reference(b) }) === null).toBe(b.length < 61);
        }
      }),
    );
  });

  it('refuses arbitrary values and every message of its own direction', () => {
    fc.assert(
      fc.property(fc.oneof(fc.anything(), fc.jsonValue()), (v) => {
        expect(decoded(v)).toBeNull();
      }),
      scaled(3),
    );
    fc.assert(
      fc.property(toApp, (m) => {
        expect(decoded(encode(m))).toBeNull();
        expect(written(encode(m))).toMatchObject(written(m));
      }),
    );
  });

  it('refuses boxes beyond 32 KiB and counters outside 1…2^53−1', () => {
    const box = (n: number) => b64(new Uint8Array(n));
    expect(decoded({ t: 'res', c: 1, box: box(61 + 32 * 1024) })).not.toBeNull();
    expect(decoded({ t: 'res', c: 1, box: box(62 + 32 * 1024) })).toBeNull();
    fc.assert(
      fc.property(fc.oneof(fc.double(), fc.maxSafeInteger()), (c) => {
        const valid = Number.isSafeInteger(c) && c > 0;
        expect(decoded({ t: 'res', c, box: box(61) }) !== null).toBe(valid);
      }),
      scaled(2),
    );
  });
});

const text = fc.string({ unit: 'binary' });
const candidate = fc.record({ id: text, title: text, username: text, totp: fc.boolean() });
/** Every answer with its reader (spec/14 §6). */
const answers: fc.Arbitrary<{ ok: Json; read: (ok: Json) => unknown; want: unknown }> = fc.oneof(
  fc.record({ items: fc.array(candidate, { maxLength: 50 }), passkey: fc.boolean(), verifies: fc.boolean() }).map((ok) => ({ ok, read: candidates, want: ok })),
  fc.record({ username: text, password: text }).map((ok) => ({ ok, read: login, want: ok })),
  fc.record({ code: text, validFor: fc.integer({ min: 0, max: 300 }) }).map((ok) => ({ ok, read: totp, want: ok })),
  text.map((id) => ({ ok: { id }, read: saved, want: id })),
  fc.boolean().map((changed) => ({ ok: { changed }, read: updated, want: changed })),
  fc.record({ accepted: fc.boolean(), verifies: fc.boolean() }).map((ok) => ({ ok, read: passkeyBegin, want: ok })),
  fc.record({ result: fc.constantFrom('done', 'elsewhere', 'cancelled', 'exists'), response: text }).map((ok) => ({ ok, read: passkeyFinish, want: ok })),
  fc.constant({ ok: {}, read: empty, want: undefined }),
);

/** The answer a reader gives, or 'refused' for a ProtocolError; any other exception fails the test. */
function outcome(f: () => unknown): { value: unknown } | 'refused' {
  try {
    return { value: f() };
  } catch (error) {
    expect(error).toBeInstanceOf(ProtocolError);
    return 'refused';
  }
}

describe('answers (properties)', () => {
  it('read back what the app wrote', () => {
    fc.assert(
      fc.property(answers, ({ ok, read, want }) => {
        expect(read(parseAnswer(JSON.stringify({ ok })))).toEqual(want);
      }),
    );
  });

  it('are refused with one key too many, one too few or a value of another type', () => {
    const top = fc.constantFrom('ok', 'error', 'x');
    fc.assert(
      fc.property(answers, fc.string(), fc.jsonValue(), top, fc.nat(3), ({ ok, read }, name, value, extra, at) => {
        fc.pre(!Object.hasOwn(ok, name));
        const refuse = (v: unknown) => {
          expect(outcome(() => read(parseAnswer(JSON.stringify(v))))).toBe('refused');
        };
        refuse({ ok: Object.fromEntries([...Object.entries(ok), [name, value]]) });
        refuse(extra === 'ok' ? [{ ok }] : { ok, [extra]: value });
        refuse(ok);
        const keys = Object.keys(ok);
        const key = keys[at % Math.max(1, keys.length)];
        if (key !== undefined) {
          const { [key]: old, ...rest } = ok;
          refuse({ ok: rest });
          // No field has more than one type, and no field is an object or null.
          refuse({ ok: { ...rest, [key]: null } });
          refuse({ ok: { ...rest, [key]: { v: old } } });
          refuse({ ok: { ...rest, [key]: [old] } });
        }
      }),
      scaled(2),
    );
  });

  it('never throw anything but the two protocol errors, for any text', () => {
    const any = fc.oneof(text, fc.json(), fc.jsonValue().map((v) => JSON.stringify({ ok: v })), fc.jsonValue().map((v) => JSON.stringify({ error: v })));
    fc.assert(
      fc.property(any, (s) => {
        let ok: Json;
        try {
          ok = parseAnswer(s);
        } catch (error) {
          expect(error instanceof ProtocolError || error instanceof AnswerError).toBe(true);
          return;
        }
        expect(JSON.parse(s)).toEqual({ ok });
        for (const read of [candidates, login, totp, saved, updated, empty]) {
          outcome(() => {
            read(ok);
          });
        }
      }),
      scaled(3),
    );
  });
});
