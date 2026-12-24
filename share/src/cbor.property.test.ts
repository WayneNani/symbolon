import { describe, expect, it } from 'vitest';
import cborVectors from '../../spec/test-vectors/cbor.json';
import { CborError, decode, type Value } from './cbor';
import { encode, fromHex, type Enc } from './test/helpers';
import { bytes, fc, scaled, text as anyText } from './test/property';

/** The value of a test input as decode returns it: maps as Map in canonical key order. */
function asValue(x: Enc): Value {
  if (typeof x !== 'object' || x instanceof Uint8Array) {
    return x;
  }
  return Array.isArray(x) ? x.map(asValue) : new Map(Object.entries(x).map(([k, v]) => [k, asValue(v)]));
}

function asInput(v: Value): Enc {
  if (v instanceof Map) {
    return Object.fromEntries([...v].map(([k, x]) => [k, asInput(x)]));
  }
  return Array.isArray(v) ? v.map(asInput) : v;
}


const text = anyText(30);
const uint = fc.oneof(fc.nat(300), fc.nat(70000), fc.maxSafeNat());
const { value } = fc.letrec<{ value: Enc }>((tie) => ({
  value: fc.oneof(
    { maxDepth: 4, withCrossShrink: true },
    fc.oneof(uint, fc.boolean(), text, bytes(0, 300)),
    fc.array(tie('value'), { maxLength: 4 }),
    fc.dictionary(text, tie('value'), { maxKeys: 5 }),
  ),
}));

/** decode's result, or null for a CborError; any other exception fails the test. */
function decoded(b: Uint8Array): Value | null {
  try {
    return decode(b);
  } catch (e) {
    expect(e).toBeInstanceOf(CborError);
    return null;
  }
}

/** Whatever decodes is the one canonical encoding of its value (spec/01 EN-1). */
function canonicalOrRefused(b: Uint8Array): boolean {
  const v = decoded(b);
  if (v !== null) {
    expect(encode(asInput(v))).toEqual(b);
  }
  return v !== null;
}

describe('decode (properties)', () => {
  it('reads every value of the subset back', () => {
    fc.assert(
      fc.property(value, (v) => {
        const got = decode(encode(v));
        expect(got).toEqual(asValue(v));
        expect(encode(asInput(got))).toEqual(encode(v));
      }),
      scaled(2),
    );
  });

  it('accepts only canonical encodings, for changed encodings and for any bytes', () => {
    let accepted = 0;
    const edit = fc.record({ at: fc.nat(), how: fc.constantFrom('set', 'insert', 'remove'), byte: fc.integer({ min: 0, max: 255 }) });
    fc.assert(
      fc.property(value, fc.array(edit, { minLength: 1, maxLength: 3 }), (v, edits) => {
        const b = Array.from(encode(v));
        for (const e of edits) {
          b.splice(e.at % (b.length + 1), e.how === 'insert' ? 0 : 1, ...(e.how === 'remove' ? [] : [e.byte]));
        }
        accepted += canonicalOrRefused(new Uint8Array(b)) ? 1 : 0;
      }),
      scaled(10),
    );
    expect(accepted).toBeGreaterThan(0);
    // Heads and arguments that random bytes rarely line up.
    const heads = fc.array(fc.constantFrom(0x00, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1f, 0x20, 0x40, 0x41, 0x5f, 0x60, 0x61, 0x62, 0x78, 0x7f, 0x80, 0x81,
      0x98, 0x9f, 0xa0, 0xa1, 0xa2, 0xb8, 0xbf, 0xc0, 0xe0, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xff, 0xef, 0xbb), { maxLength: 12 });
    fc.assert(fc.property(fc.oneof(heads.map((h) => new Uint8Array(h)), bytes(0, 40)), (b) => {
      canonicalOrRefused(b);
    }), scaled(10));
  });

  it('refuses every truncation and every additional byte', () => {
    fc.assert(
      fc.property(value, fc.nat(), fc.integer({ min: 0, max: 255 }), (v, at, extra) => {
        const b = encode(v);
        expect(decoded(b.slice(0, at % b.length))).toBeNull();
        expect(decoded(new Uint8Array([...b, extra]))).toBeNull();
      }),
    );
  });

  it('refuses an argument that is not in its shortest form and integers beyond 2^53 - 1', () => {
    fc.assert(
      fc.property(uint, fc.constantFrom(1, 2, 4, 8), fc.constantFrom(0, 2, 3, 4), (n, size, major) => {
        const argument = Array.from({ length: size }, (_, i) => Number((BigInt(n) >> BigInt(8 * (size - 1 - i))) & 0xffn));
        fc.pre(BigInt(n) < 1n << BigInt(8 * size));
        const head = [(major << 5) | (24 + Math.log2(size)), ...argument];
        const shortest = encode(n).length - 1 === size;
        if (major === 0) {
          expect(decoded(new Uint8Array(head))).toBe(shortest ? n : null);
        } else if (!shortest) {
          const items = Array.from({ length: Math.min(n, 300) }, () => (major === 4 ? 0 : 0x61));
          expect(decoded(new Uint8Array([...head, ...items]))).toBeNull();
        }
      }),
      scaled(2),
    );
    fc.assert(
      fc.property(fc.bigInt({ min: 1n << 53n, max: (1n << 64n) - 1n }), (n) => {
        expect(decoded(new Uint8Array([0x1b, ...Array.from({ length: 8 }, (_, i) => Number((n >> BigInt(56 - 8 * i)) & 0xffn))]))).toBeNull();
      }),
    );
  });
});

interface Vector { name: string; input: { cbor: string; diag: string }; valid: boolean; error?: string }

/**
 * spec/test-vectors/cbor.json (core/cbor). The page knows a subset without null, negative integers and integers above
 * 2^53 - 1, so it may refuse more; it must refuse every document that no schema allows.
 */
describe('cbor.json', () => {
  const vectors = cborVectors.vectors as Vector[];
  // Valid CBOR of the subset that only the schema of the vectors or a later NFC check refuses.
  const laterChecks = ['unknown key', 'text not NFC'];
  const outside = ['uint 2^64-1', 'any: nested values'];
  it.each(vectors.map((v) => [v.name, v] as const))('%s', (name, v) => {
    const b = fromHex(v.input.cbor);
    const readable = v.valid ? !outside.includes(name) : laterChecks.includes(name);
    expect(canonicalOrRefused(b)).toBe(readable);
  });
});
