import { describe, expect, it } from 'vitest';
import { CborError, decode, exactMap } from './cbor';
import { encode, fromHex } from './test/helpers';

describe('decode', () => {
  it('decodes the types of the share-link schemas', () => {
    expect(decode(fromHex('00'))).toBe(0);
    expect(decode(fromHex('17'))).toBe(23);
    expect(decode(fromHex('1818'))).toBe(24);
    expect(decode(fromHex('190100'))).toBe(256);
    expect(decode(fromHex('1a00010000'))).toBe(65536);
    expect(decode(fromHex('1b0000000100000000'))).toBe(2 ** 32);
    expect(decode(fromHex('1b001fffffffffffff'))).toBe(Number.MAX_SAFE_INTEGER);
    expect(decode(fromHex('f4'))).toBe(false);
    expect(decode(fromHex('f5'))).toBe(true);
    expect(decode(fromHex('4201ff'))).toEqual(new Uint8Array([1, 255]));
    expect(decode(fromHex('63c3bc61'))).toBe('üa');
    expect(decode(fromHex('64efbbbf61'))).toBe('\uFEFFa');
    expect(decode(fromHex('820102'))).toEqual([1, 2]);
    const m = decode(encode({ v: 1, id: new Uint8Array([7]), created: 2 }));
    expect(m).toBeInstanceOf(Map);
    expect([...(m as Map<string, unknown>).keys()]).toEqual(['v', 'id', 'created']);
  });

  it.each([
    ['truncated head', ''],
    ['truncated argument', '19'],
    ['truncated bytes', '4301'],
    ['indefinite length', '5f'],
    ['reserved additional info', '1c'],
    ['negative integer', '20'],
    ['tag', 'c000'],
    ['float', 'f93c00'],
    ['null', 'f6'],
    ['non-shortest 1 byte', '1817'],
    ['non-shortest 2 bytes', '1900ff'],
    ['non-shortest 4 bytes', '1a0000ffff'],
    ['non-shortest 8 bytes', '1b00000000ffffffff'],
    ['integer too large', '1b0020000000000000'],
    ['invalid UTF-8', '62c328'],
    ['text truncated', '6261'],
    ['trailing bytes', '0000'],
    ['map key not text', 'a10101'],
    ['map key missing', 'a1'],
    ['unsorted keys', 'a2616201616101'],
    ['duplicate keys', 'a2616101616101'],
    ['too deep', '8181818181818181818100'],
    ['too deep, in maps', `${'a16161'.repeat(9)}00`],
  ])('rejects %s', (_, hex) => {
    expect(() => decode(fromHex(hex))).toThrow(CborError);
  });

  it('accepts the maximum nesting depth', () => {
    expect(decode(fromHex('818181818181818100'))).toEqual([[[[[[[[0]]]]]]]]);
  });
});

describe('exactMap', () => {
  it('requires exactly the given keys', () => {
    const m = decode(encode({ a: 1, b: 2 }));
    expect(exactMap(m, ['a', 'b']).get('b')).toBe(2);
    expect(() => exactMap(m, ['a'])).toThrow(CborError);
    expect(() => exactMap(m, ['a', 'c'])).toThrow(CborError);
    expect(() => exactMap([1], [])).toThrow(CborError);
  });
});
