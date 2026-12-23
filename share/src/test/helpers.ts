import axe from 'axe-core';
import { expect } from 'vitest';
import { concat, label } from '../crypto';
import { deriveKeys as requestKeys } from '../request/keys';
import type { Link as RequestLink } from '../request/link';

export function fromHex(s: string): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}

export function toHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

/** expectAccessible runs axe on the whole document (color-contrast needs a layout, which jsdom lacks). */
export async function expectAccessible(): Promise<void> {
  const results = await axe.run(document.documentElement, { rules: { 'color-contrast': { enabled: false } } });
  expect(results.violations.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
}

/** A minimal canonical CBOR encoder for test inputs (maps are sorted by encoded key). */
export type Enc = number | boolean | string | Uint8Array | Enc[] | { [key: string]: Enc };

function head(major: number, n: number): number[] {
  if (n < 24) {
    return [(major << 5) | n];
  }
  if (n < 256) {
    return [(major << 5) | 24, n];
  }
  if (n < 65536) {
    return [(major << 5) | 25, n >> 8, n & 0xff];
  }
  const be32 = (x: number): number[] => [x >>> 24, (x >> 16) & 0xff, (x >> 8) & 0xff, x & 0xff];
  if (n < 2 ** 32) {
    return [(major << 5) | 26, ...be32(n)];
  }
  return [(major << 5) | 27, ...be32(Math.floor(n / 2 ** 32)), ...be32(n % 2 ** 32)];
}

export function encode(v: Enc): Uint8Array<ArrayBuffer> {
  const out: number[] = [];
  const put = (x: Enc): void => {
    if (typeof x === 'number') {
      out.push(...head(0, x));
    } else if (typeof x === 'boolean') {
      out.push(x ? 0xf5 : 0xf4);
    } else if (typeof x === 'string') {
      const b = new TextEncoder().encode(x);
      out.push(...head(3, b.length), ...b);
    } else if (x instanceof Uint8Array) {
      out.push(...head(2, x.length), ...x);
    } else if (Array.isArray(x)) {
      out.push(...head(4, x.length));
      x.forEach(put);
    } else {
      const entries = Object.entries(x).map(([k, val]) => [encode(k), val] as const);
      entries.sort(([a], [b]) => {
        for (let i = 0; i < Math.min(a.length, b.length); i++) {
          if (a[i] !== b[i]) {
            return (a[i] ?? 0) - (b[i] ?? 0);
          }
        }
        return a.length - b.length;
      });
      out.push(...head(5, entries.length));
      for (const [k, val] of entries) {
        out.push(...k);
        put(val);
      }
    }
  };
  put(v);
  return new Uint8Array(out);
}

/** caeadSeal is CAEAD-GCM (spec/01 §4) with a fixed nonce: the sender side, for tests. */
export async function caeadSeal(key: Uint8Array<ArrayBuffer>, purpose: string, ad: Uint8Array<ArrayBuffer>,
  pt: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const subtle = globalThis.crypto.subtle;
  const nonce = new Uint8Array(12).fill(7);
  const adHash = new Uint8Array(await subtle.digest('SHA-256', ad));
  const lbl = new TextEncoder().encode(purpose);
  const prefix = new TextEncoder().encode('symbolon/v1/caead');
  const info = new Uint8Array([...prefix, 1, 0, lbl.length, ...lbl, ...adHash]); // g = 1, len16(label), label
  const hk = await subtle.importKey('raw', key, 'HKDF', false, ['deriveBits']);
  const okm = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: nonce, info }, hk, 512));
  const aes = await subtle.importKey('raw', okm.slice(32), 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: adHash }, aes, pt));
  return new Uint8Array([1, ...nonce, ...okm.slice(0, 32), ...ct]);
}

/** sealShare builds meta and ciphertext of a share for a link with WebCrypto (the sender side, for tests). */
export async function sealShare(link: { id: Uint8Array<ArrayBuffer>; key: Uint8Array<ArrayBuffer>; password: boolean },
  content: Enc, enc: Uint8Array<ArrayBuffer>, term: { created: number; expires: number } = { created: 1, expires: 2 }):
Promise<{ meta: Uint8Array<ArrayBuffer>; blob: Uint8Array<ArrayBuffer> }> {
  const meta = encode({ v: 1, id: link.id, password: link.password, ...term, max_views: 1 });
  return { meta, blob: await caeadSeal(enc, 'share', meta, encode(content)) };
}

export function url64(b: Uint8Array): string {
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export interface RequestSpec {
  purpose: string;
  fields: { name: string; concealed: boolean }[];
}

/** sealRequest is the requester's side: an X25519 key, terms, the sealed form and the pin in the link (spec/18 §3, §4). */
export async function sealRequest(s: { id: Uint8Array<ArrayBuffer>; key: Uint8Array<ArrayBuffer>; email?: boolean }, sk: Uint8Array<ArrayBuffer>,
  f: RequestSpec, term: { created: number; expires: number } = { created: 1, expires: 2 }):
Promise<{ link: RequestLink; terms: Uint8Array<ArrayBuffer>; blob: Uint8Array<ArrayBuffer> }> {
  const subtle = globalThis.crypto.subtle;
  const der = concat(new Uint8Array([0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x6e, 4, 0x22, 4, 0x20]), sk);
  const priv = await subtle.importKey('pkcs8', der, { name: 'X25519' }, false, ['deriveBits']);
  const base = await subtle.importKey('raw', concat(new Uint8Array([9]), new Uint8Array(31)), { name: 'X25519' }, true, []);
  const pk = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: base }, priv, 256));
  const terms = encode({ v: 1, id: s.id, password: false, ...term, max_submissions: 1 });
  const plain = encode({ v: 1, kem: 1, pk, purpose: f.purpose, fields: f.fields.map((x) => ({ ...x })), pad: new Uint8Array(3) });
  const hash = async (b: Uint8Array<ArrayBuffer>) => new Uint8Array(await subtle.digest('SHA-256', b));
  const pin = await hash(concat(label('request-pin'), await hash(terms), await hash(plain)));
  const link: RequestLink = { ...s, password: false, pin };
  const keys = await requestKeys(subtle, link, '');
  return { link, terms, blob: await caeadSeal(keys.form, 'request-meta', terms, plain) };
}
