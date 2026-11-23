import axe from 'axe-core';
import { expect } from 'vitest';
import type { Bytes } from '../protocol/bytes';

export const subtle = globalThis.crypto.subtle;
export const random = (n: number): Bytes => globalThis.crypto.getRandomValues(new Uint8Array(n));

export function fromHex(s: string): Bytes {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}

export function toHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

/** The X25519 private key of a raw 32-byte scalar (PKCS#8 wrapper), for the vectors. */
export function importX25519(seed: Bytes): Promise<CryptoKey> {
  const prefix = fromHex('302e020100300506032b656e04220420');
  const der = new Uint8Array(prefix.length + 32);
  der.set(prefix);
  der.set(seed, prefix.length);
  return subtle.importKey('pkcs8', der, { name: 'X25519' }, false, ['deriveBits']);
}

/** Runs axe on the whole document (color-contrast needs a layout, which jsdom lacks). */
export async function expectAccessible(): Promise<void> {
  const results = await axe.run(document.documentElement, { rules: { 'color-contrast': { enabled: false } } });
  expect(results.violations.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
}
