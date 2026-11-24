import { describe, expect, it } from 'vitest';
import { checkPin, deriveKeys } from './keys';
import { maxPassword, type Link } from './link';

const subtle = globalThis.crypto.subtle;
const plain: Link = { id: new Uint8Array(16), key: new Uint8Array(32), password: false, pin: new Uint8Array(32) };
const withPassword: Link = { ...plain, password: true };

describe('deriveKeys', () => {
  it.each([
    ['a password for a link without one', plain, 'x'],
    ['no password for a password link', withPassword, ''],
    ['a too long password', withPassword, 'p'.repeat(maxPassword + 1)],
  ])('refuses %s', async (_, link, password) => {
    await expect(deriveKeys(subtle, link, password)).rejects.toMatchObject({ failure: 'password' });
  });

  it('derives independent form key and access secret', async () => {
    const k = await deriveKeys(subtle, plain, '');
    expect(k.form.length).toBe(32);
    expect(k.access.length).toBe(32);
    expect(k.form).not.toEqual(k.access);
  });
});

describe('checkPin', () => {
  it('refuses terms and form that do not hash to the pin', async () => {
    await expect(checkPin(subtle, plain, new Uint8Array([1]), new Uint8Array([2]))).rejects.toMatchObject({ failure: 'pin' });
  });
});
