import { describe, expect, it } from 'vitest';
import { decode, exactMap } from '../cbor';
import { maxPayload, maxValue, padBlock } from './link';
import { encodePayload } from './payload';

describe('encodePayload', () => {
  it('writes canonical CBOR padded to 256 bytes with NFC values', () => {
    const b = encodePayload(['a', 'é'], 2);
    expect(b.length % padBlock).toBe(0);
    const m = exactMap(decode(b), ['v', 'values', 'pad']);
    expect(m.get('v')).toBe(1);
    expect(m.get('values')).toEqual(['a', 'é']);
    expect((m.get('pad') as Uint8Array).every((x) => x === 0)).toBe(true);
  });

  it.each([0, 1, 20, 23, 24, 200, 230, 255, 256, 300, 4000])('pads a value of %i bytes exactly', (n) => {
    const b = encodePayload(['x'.repeat(n)], 1);
    expect(b.length % padBlock).toBe(0);
    expect(() => decode(b)).not.toThrow();
  });

  it('accepts the longest values up to the payload limit', () => {
    expect(encodePayload(['v'.repeat(maxValue)], 1).length).toBeLessThanOrEqual(maxPayload);
    let n = maxValue;
    while (n > 0) {
      try {
        expect(encodePayload(['a'.repeat(maxValue), 'b'.repeat(n)], 2).length).toBe(maxPayload);
        return;
      } catch {
        n--;
      }
    }
    throw new Error('no payload of the limit');
  });

  it.each([
    ['too few values', ['a'], 2],
    ['too many values', ['a', 'b', 'c'], 2],
    ['a value too long', ['v'.repeat(maxValue + 1)], 1],
    ['the payload too long', ['v'.repeat(maxValue), 'w'.repeat(maxValue)], 2],
  ])('rejects %s', (_, values, n) => {
    expect(() => encodePayload(values, n)).toThrow(expect.objectContaining({ failure: 'payload' }) as Error);
  });
});
