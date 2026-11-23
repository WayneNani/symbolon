import { describe, expect, it } from 'vitest';
import { caeadGcmOpen, concat, constantTimeEqual, deriveKeys, label, passwordKey } from './crypto';
import { maxContent, ShareError, type Link } from './link';

const subtle = globalThis.crypto.subtle;
const link: Link = { id: new Uint8Array(16).fill(1), key: new Uint8Array(32).fill(2), password: false };

describe('key schedule', () => {
  it('refuses a password for a plain link and requires one for a password link', async () => {
    await expect(deriveKeys(subtle, link, 'x')).rejects.toMatchObject({ failure: 'password' });
    await expect(deriveKeys(subtle, { ...link, password: true }, '')).rejects.toMatchObject({ failure: 'password' });
    await expect(passwordKey(subtle, 'p'.repeat(1025), link.id)).rejects.toThrow(ShareError);
  });
  it('binds the mode and the link key', async () => {
    const plain = await deriveKeys(subtle, link, '');
    const other = await deriveKeys(subtle, { ...link, key: new Uint8Array(32).fill(3) }, '');
    expect(constantTimeEqual(plain.access, other.access)).toBe(false);
    expect(plain.enc.length).toBe(32);
  });
  it('normalises the password to NFC', async () => {
    const a = await passwordKey(subtle, 'Grüße', link.id);
    const b = await passwordKey(subtle, 'Grüße', link.id);
    expect(constantTimeEqual(a, b)).toBe(true);
  });
});

describe('helpers', () => {
  it('labels and concatenates', () => {
    expect(new TextDecoder().decode(label('share'))).toBe('symbolon/v1/share');
    expect(concat(new Uint8Array([1]), new Uint8Array([2, 3]))).toEqual(new Uint8Array([1, 2, 3]));
  });
  it('compares in constant time', () => {
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true);
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false);
    expect(constantTimeEqual(new Uint8Array([1]), new Uint8Array([1, 0]))).toBe(false);
    expect(constantTimeEqual(new Uint8Array([1, 0]), new Uint8Array([1]))).toBe(false);
  });
});

describe('caeadGcmOpen', () => {
  it('rejects ciphertexts outside the size bounds before decrypting', async () => {
    const key = new Uint8Array(32);
    await expect(caeadGcmOpen(subtle, key, 'share', new Uint8Array(), new Uint8Array(59))).rejects.toMatchObject({ failure: 'integrity' });
    await expect(caeadGcmOpen(subtle, key, 'share', new Uint8Array(), new Uint8Array(maxContent + 61)))
      .rejects.toMatchObject({ failure: 'integrity' });
    await expect(caeadGcmOpen(subtle, key, 'share', new Uint8Array(), new Uint8Array(60))).rejects.toMatchObject({ failure: 'integrity' });
  });
});
