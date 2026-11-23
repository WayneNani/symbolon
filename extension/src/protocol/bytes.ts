/** Byte helpers of the protocol (spec/14 §3–§5): labels, concatenation, len16, base64url without padding. */

const encoder = new TextEncoder();

export type Bytes = Uint8Array<ArrayBuffer>;

/** LABEL(x) = "symbolon/v1/" ‖ x. */
export function label(x: string): Bytes {
  return encoder.encode(`symbolon/v1/${x}`);
}

export function utf8(s: string): Bytes {
  return encoder.encode(s);
}

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) {
    out.set(p, i);
    i += p.length;
  }
  return out;
}

/** len16(b) ‖ b. */
export function len16(b: Uint8Array): Bytes {
  return concat(new Uint8Array([b.length >> 8, b.length & 0xff]), b);
}

/** u64be(n) for an integer 0…2^53−1. */
export function u64be(n: number): Bytes {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n));
  return out;
}

const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** base64url without padding. */
export function b64(b: Uint8Array): string {
  let out = '';
  for (let i = 0; i < b.length; i += 3) {
    const n = ((b[i] ?? 0) << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    const chars = Math.min(4, Math.ceil(((b.length - i) * 8) / 6));
    for (let j = 0; j < chars; j++) {
      out += alphabet.charAt((n >> (18 - 6 * j)) & 63);
    }
  }
  return out;
}

/** Decodes canonical base64url without padding; null for anything else (other characters, a tail with bits set). */
export function unb64(s: string): Bytes | null {
  if (s.length % 4 === 1) {
    return null;
  }
  const out = new Uint8Array(Math.floor((s.length * 6) / 8));
  let bits = 0;
  let value = 0;
  let o = 0;
  for (const c of s) {
    const v = alphabet.indexOf(c);
    if (v < 0) {
      return null;
    }
    value = (value << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (value >> bits) & 0xff;
    }
  }
  if ((value & ((1 << bits) - 1)) !== 0) {
    return null;
  }
  return out;
}

/** Constant-time comparison of two byte strings or digit strings. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  let d = a.length ^ b.length;
  a.forEach((x, i) => {
    d |= x ^ (b[i] ?? 0);
  });
  return d === 0;
}
