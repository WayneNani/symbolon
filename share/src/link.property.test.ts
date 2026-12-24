/**
 * Share links and request links against every fragment, meta and content a server or a damaged link can produce
 * (spec/08 SL-5, SL-8, SL-9; spec/18 RL-5, RL-8, RL-9): the parsers read back what the sender wrote and refuse the
 * rest with their own error class, never with another exception.
 */
import { describe, expect, it } from 'vitest';
import { fromBase64, FetchError, post, type Fetch } from './api';
import { decodeBase64url, maxLifetime, modeOf, parseContent, parseFragment, parseMeta, ShareError, type Link } from './link';
import { maxPayload, parseForm, parseFragment as parseRequest, parseTerms, RequestError, type Link as RequestLink } from './request/link';
import { decode, exactMap } from './cbor';
import { encodePayload } from './request/payload';
import { encode, type Enc } from './test/helpers';
import { bytes, fc, scaled, text } from './test/property';

function b64url(b: Uint8Array): string {
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** The failure of a parser, null if it accepted; an exception of another class fails the test. */
function failure(f: () => unknown, of: typeof ShareError | typeof RequestError = ShareError): string | null {
  try {
    f();
    return null;
  } catch (e) {
    expect(e).toBeInstanceOf(of);
    return (e as ShareError | RequestError).failure;
  }
}

const bits = fc.record({ password: fc.boolean(), email: fc.boolean() });
const alphabet = Array.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_');

describe('fragments (properties)', () => {
  it('come back with mode, id, key and pin', () => {
    fc.assert(
      fc.property(bits, bytes(16), bytes(32), bytes(32), (mode, id, key, pin) => {
        const byte = 1 + (mode.password ? 1 : 0) + (mode.email ? 2 : 0);
        const link = parseFragment(b64url(new Uint8Array([byte, ...id, ...key])));
        expect(link).toEqual({ id, key, ...mode });
        expect(modeOf(link)).toBe(byte);
        expect(parseRequest(b64url(new Uint8Array([byte, ...id, ...key, ...pin])))).toEqual({ id, key, pin, ...mode });
      }),
    );
  });

  it('have exactly one spelling: any other text is a broken link or names other bytes', () => {
    const char = fc.oneof({ weight: 9, arbitrary: fc.constantFrom(...alphabet) }, { weight: 1, arbitrary: fc.string({ unit: 'binary', minLength: 1, maxLength: 1 }) });
    const edit = fc.record({ at: fc.nat(), char, how: fc.constantFrom('set', 'insert', 'remove') });
    const check = (s: string, size: number): void => {
      let b: Uint8Array | null = null;
      if (size === 49) {
        if (failure(() => (b = whole(parseFragment(s)))) !== null) {
          return;
        }
      } else if (failure(() => (b = whole(parseRequest(s))), RequestError) !== null) {
        return;
      }
      expect(b).toHaveLength(size);
      expect(b64url(b!)).toBe(s);
    };
    fc.assert(
      fc.property(fc.constantFrom(49, 81), fc.integer({ min: 0, max: 6 }), bytes(81), fc.array(edit, { maxLength: 3 }), (size, mode, rest, edits) => {
        const s = b64url(new Uint8Array([mode, ...rest.slice(1, size)])).split('');
        expect(failure(() => (size === 49 ? parseFragment(s.join('')) : parseRequest(s.join(''))), size === 49 ? ShareError : RequestError)).toBe(mode >= 1 && mode <= 4 ? null : 'link');
        for (const e of edits) {
          s.splice(e.at % (s.length + 1), e.how === 'insert' ? 0 : 1, ...(e.how === 'remove' ? [] : [e.char]));
        }
        check(s.join(''), size);
        check(s.join(''), 130 - size);
      }),
      scaled(5),
    );
    fc.assert(fc.property(fc.string({ unit: 'binary' }), (s) => {
      expect(failure(() => parseFragment(s))).toBe('link');
      expect(failure(() => parseRequest(s), RequestError)).toBe('link');
    }));
  });

  it('decode base64url as the platform does, only stricter', () => {
    fc.assert(
      fc.property(fc.array(fc.constantFrom(...alphabet, '+', '/', '=', ' ', 'ä'), { minLength: 1, maxLength: 12 }).map((c) => c.join('')), (s) => {
        const canonical = (): boolean => {
          try {
            return b64url(Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))) === s;
          } catch {
            return false;
          }
        };
        if (canonical()) {
          expect(b64url(decodeBase64url(s))).toBe(s);
        } else {
          expect(failure(() => decodeBase64url(s))).toBe('link');
        }
      }),
      scaled(5),
    );
  });
});

function whole(l: Link | RequestLink): Uint8Array {
  return new Uint8Array([modeOf(l), ...l.id, ...l.key, ...('pin' in l ? l.pin : [])]);
}

const uint = fc.nat(4e9);
const span = fc.oneof(fc.integer({ min: 1, max: maxLifetime }), fc.constantFrom(1, maxLifetime));
/** Values that no field of the schemas takes in place of its own (another type, or out of its range). */
const wrongFor: Record<string, Enc[]> = {
  v: [0, 2, true, '1', new Uint8Array([1])],
  id: ['x', 1, new Uint8Array(15), new Uint8Array(17), []],
  password: [0, 1, 'true'],
  created: ['1', true, new Uint8Array(1)],
  expires: ['1', true, 0],
  max_views: [0, 101, '1', true],
  max_submissions: [0, 11, '1', true],
  title: [1, true, 'x'.repeat(201), 'e\u0301', new Uint8Array(1)],
  fields: [[], 1, {}, [1], [[]], [{}]],
  pad: ['', 0, new Uint8Array([0, 1]), []],
  kem: [0, 2, '1', true],
  pk: [new Uint8Array(31), new Uint8Array(33), 'x'.repeat(32)],
  purpose: ['', 1, 'x'.repeat(1001), 'e\u0301'],
  name: [1, 'x'.repeat(201), 'e\u0301'],
  value: [1, 'e\u0301', 'x'.repeat(16385), true],
  concealed: [0, 1, 'true'],
};

/** Every document that differs from m in one key: missing, additional, or with a value its field does not take. */
function spoiled(m: Record<string, Enc>, extra: string): Record<string, Enc>[] {
  return [
    ...(Object.hasOwn(m, extra) ? [] : [Object.fromEntries([...Object.entries(m), [extra, 1]])]),
    ...Object.keys(m).flatMap((k) => [Object.fromEntries(Object.entries(m).filter(([x]) => x !== k)), ...wrongFor[k]!.map((w) => ({ ...m, [k]: w }))]),
  ];
}

describe('meta and terms (properties)', () => {
  it('are read only for their link and inside the limits', () => {
    fc.assert(
      fc.property(bits, bytes(16), bytes(32), uint, span, fc.integer({ min: 1, max: 10 }), fc.nat(15), text(5), (mode, id, key, created, lifetime, count, at, extra) => {
        const link = { id, key, pin: key, ...mode };
        const base = { v: 1, id, password: mode.password, created, expires: created + lifetime };
        const meta: Record<string, Enc> = { ...base, max_views: count * 10 };
        const terms: Record<string, Enc> = { ...base, max_submissions: count };
        const want = { password: mode.password, created, expires: created + lifetime };
        expect(parseMeta(encode(meta), link)).toEqual({ ...want, maxViews: count * 10 });
        expect(parseTerms(encode(terms), link)).toEqual({ ...want, maxSubmissions: count });

        const otherId = id.slice();
        otherId[at]! ^= 1;
        for (const other of [{ ...link, id: otherId }, { ...link, password: !mode.password }]) {
          expect(failure(() => parseMeta(encode(meta), other))).toBe('meta');
          expect(failure(() => parseTerms(encode(terms), other), RequestError)).toBe('terms');
        }
        const late = [{ expires: created }, { expires: created + maxLifetime + 1 }, { expires: created + lifetime, created: created + lifetime + 1 }];
        for (const m of [...spoiled(meta, extra), ...late.map((l) => ({ ...meta, ...l }))]) {
          expect(failure(() => parseMeta(encode(m), link))).toBe('meta');
        }
        for (const m of [...spoiled(terms, extra), ...late.map((l) => ({ ...terms, ...l }))]) {
          expect(failure(() => parseTerms(encode(m), link), RequestError)).toBe('terms');
        }
      }),
      scaled(0.5),
    );
  });

  it('refuse arbitrary bytes with their own error', () => {
    const link = { id: new Uint8Array(16), key: new Uint8Array(32), pin: new Uint8Array(32), password: false };
    fc.assert(
      fc.property(bytes(0, 300), (b) => {
        expect(failure(() => parseMeta(b, link))).toBe('meta');
        expect(failure(() => parseContent(b))).toBe('content');
        expect(failure(() => parseTerms(b, link), RequestError)).toBe('terms');
        expect(failure(() => parseForm(b), RequestError)).toBe('form');
      }),
      scaled(2),
    );
  });
});

const nfc = (max: number) => text(max).map((s) => s.normalize('NFC'));
const field = fc.record({ name: nfc(20), value: nfc(40), concealed: fc.boolean() });
const named = fc.uniqueArray(fc.record({ name: nfc(20).filter((s) => s !== ''), concealed: fc.boolean() }), { minLength: 1, maxLength: 16, selector: (f) => f.name });

describe('content and form (properties)', () => {
  it('show exactly what the sender wrote', () => {
    fc.assert(
      fc.property(nfc(40), fc.array(field, { minLength: 1, maxLength: 32 }), fc.nat(300), (title, fields, pad) => {
        expect(parseContent(encode({ v: 1, title, fields, pad: new Uint8Array(pad) }))).toEqual({ title, fields });
      }),
    );
    fc.assert(
      fc.property(bytes(32), nfc(40).filter((s) => s !== ''), named, fc.nat(300), (pk, purpose, fields, pad) => {
        expect(parseForm(encode({ v: 1, kem: 1, pk, purpose, fields, pad: new Uint8Array(pad) }))).toEqual({ pk, purpose, fields });
      }),
    );
  });

  it('refuse a document that differs from the schema in one place', () => {
    const extra = text(5);
    fc.assert(
      fc.property(fc.array(field, { minLength: 1, maxLength: 3 }), fc.nat(), extra, (fields, at, x) => {
        const m: Record<string, Enc> = { v: 1, title: 't', fields, pad: new Uint8Array(3) };
        const one = at % fields.length;
        const inField = spoiled(fields[one]!, x).map((f) => ({ ...m, fields: fields.map((old, i) => (i === one ? f : old)) }));
        for (const bad of [...spoiled(m, x), ...inField, { ...m, fields: Array.from({ length: 33 }, () => fields[0]!) }]) {
          expect(failure(() => parseContent(encode(bad)))).toBe('content');
        }
      }),
      scaled(0.3),
    );
    fc.assert(
      fc.property(bytes(32), named, fc.nat(), extra, (pk, fields, at, x) => {
        const m: Record<string, Enc> = { v: 1, kem: 1, pk, purpose: 'p', fields, pad: new Uint8Array(3) };
        const one = at % fields.length;
        const inField = [...spoiled(fields[one]!, x), { ...fields[one]!, name: '' }].map((f) => ({ ...m, fields: fields.map((old, i) => (i === one ? f : old)) }));
        const twice = { ...m, fields: [...fields.slice(0, 15), fields[one % 15]!] };
        for (const bad of [...spoiled(m, x), ...inField, twice, { ...m, fields: Array.from({ length: 17 }, (_, i) => ({ name: String(i), concealed: false })) }, { ...m, pad: new Uint8Array(4096) }]) {
          expect(failure(() => parseForm(encode(bad)), RequestError)).toBe('form');
        }
      }),
      scaled(0.3),
    );
  });
});

describe('payload (properties)', () => {
  it('carries the NFC values in order and hides their length up to 256 bytes', () => {
    fc.assert(
      fc.property(fc.array(fc.oneof(text(40), text(600)), { minLength: 1, maxLength: 16 }), (values) => {
        const b = encodePayload(values, values.length);
        const m = exactMap(decode(b), ['v', 'values', 'pad']);
        expect(m.get('v')).toBe(1);
        expect(m.get('values')).toEqual(values.map((v) => v.normalize('NFC')));
        const pad = m.get('pad') as Uint8Array;
        expect(pad.every((x) => x === 0)).toBe(true);
        expect(b.length % 256).toBe(0);
        // No shorter padding reaches a multiple of 256, counted with the length of its own CBOR head.
        const size = (n: number): number => encode(new Uint8Array(n)).length;
        for (let n = 0; n < pad.length; n++) {
          expect((b.length - size(pad.length) + size(n)) % 256).not.toBe(0);
        }
        expect(b.length).toBeLessThanOrEqual(maxPayload);
        expect(failure(() => encodePayload(values, values.length + 1), RequestError)).toBe('payload');
      }),
    );
  });
});

describe('answers of the server (properties)', () => {
  it('end in an object or a FetchError, whatever status and body', async () => {
    const body = fc.oneof(fc.json(), fc.string({ unit: 'binary' }), fc.constantFrom('', 'null', '[]', '{}'));
    await fc.assert(
      fc.asyncProperty(fc.oneof(fc.constantFrom(200, 401, 403, 404, 429, 500), fc.integer({ min: 200, max: 599 })), body, async (status, b) => {
        const fetchFn: Fetch = () => Promise.resolve(new Response([204, 205, 304].includes(status) ? null : b, { status }));
        try {
          const got = await post(fetchFn, 'https://vault.example.org/x', {});
          expect(status).toBeLessThan(300);
          expect(got).toEqual(JSON.parse(b));
        } catch (e) {
          expect(e).toBeInstanceOf(FetchError);
          const want = { 401: 'code', 403: 'denied', 404: 'gone', 429: 'limited' }[status] ?? 'server';
          expect((e as FetchError).failure).toBe(want);
        }
      }),
      scaled(2),
    );
    fc.assert(fc.property(fc.oneof(fc.anything(), fc.string()), (v) => {
      try {
        expect(fromBase64(v)).toBeInstanceOf(Uint8Array);
        expect(typeof v).toBe('string');
      } catch (e) {
        expect(e).toBeInstanceOf(FetchError);
      }
    }), scaled(2));
    fc.assert(fc.property(bytes(0, 100), (b) => {
      expect(fromBase64(btoa(String.fromCharCode(...b)))).toEqual(b);
    }));
  });
});
