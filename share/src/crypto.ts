/**
 * Key schedule (spec/08 §3) and CAEAD-GCM (spec/01 §4) with WebCrypto only (review A13): PBKDF2-HMAC-SHA-256 with
 * 600 000 iterations for the optional password, HKDF-SHA-256, AES-256-GCM, SHA-256. The subtle crypto object is
 * passed in, so tests run the same code against Node's WebCrypto.
 */
import { maxContent, maxPassword, modeOf, ShareError, type Link } from './link';

export const iterations = 600_000;
/** The generation byte g in front of every CAEAD-GCM output (spec/01 §1.1); the page knows only generation 1. */
const generation = 1;
const gcmNonce = 12;
const commitment = 32;
const gcmOverhead = 1 + gcmNonce + commitment + 16;

const encoder = new TextEncoder();

/** label returns LABEL(x) = "symbolon/v1/" ‖ x. */
export function label(x: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(`symbolon/v1/${x}`);
}

export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) {
    out.set(p, i);
    i += p.length;
  }
  return out;
}

async function hkdf(subtle: SubtleCrypto, ikm: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>,
  info: Uint8Array<ArrayBuffer>, bytes: number): Promise<Uint8Array<ArrayBuffer>> {
  const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, bytes * 8));
}

/** passwordKey is P = PBKDF2-HMAC-SHA-256(UTF-8(NFC(password)), LABEL("share-password") ‖ id, 600 000, 32). */
export async function passwordKey(subtle: SubtleCrypto, password: string, id: Uint8Array<ArrayBuffer>):
Promise<Uint8Array<ArrayBuffer>> {
  const pw = encoder.encode(password.normalize('NFC'));
  if (pw.length === 0 || pw.length > maxPassword) {
    throw new ShareError('password');
  }
  const key = await subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
  const salt = concat(label('share-password'), id);
  return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256));
}

export interface Keys {
  /** K, the content key. */
  enc: Uint8Array<ArrayBuffer>;
  /** A, the access secret sent to the server. */
  access: Uint8Array<ArrayBuffer>;
  /** K_mail, the address key sent with a code request of a link with email (spec/18 MC-2). */
  mail: Uint8Array<ArrayBuffer>;
}

/** hkdfKeys is the 96-byte HKDF of SL-7 and RL-7 with the email extension MC-2: K ‖ A ‖ K_mail. */
export async function hkdfKeys(subtle: SubtleCrypto, ikm: Uint8Array<ArrayBuffer>, id: Uint8Array<ArrayBuffer>,
  info: string, mode: number): Promise<{ k: Uint8Array<ArrayBuffer>; access: Uint8Array<ArrayBuffer>;
  mail: Uint8Array<ArrayBuffer> }> {
  const okm = await hkdf(subtle, ikm, id, concat(label(info), new Uint8Array([mode])), 96);
  return { k: okm.slice(0, 32), access: okm.slice(32, 64), mail: okm.slice(64) };
}

/** deriveKeys runs the key schedule SL-6, SL-7. A password link needs a password; a plain link refuses one. */
export async function deriveKeys(subtle: SubtleCrypto, link: Link, password: string): Promise<Keys> {
  let ikm = link.key;
  if (link.password) {
    ikm = concat(link.key, await passwordKey(subtle, password, link.id));
  } else if (password !== '') {
    throw new ShareError('password');
  }
  const { k, access, mail } = await hkdfKeys(subtle, ikm, link.id, 'share-key', modeOf(link));
  return { enc: k, access, mail };
}

/** verifier is V = H(LABEL("share-access") ‖ A) (only for tests: the server computes it). */
export async function verifier(subtle: SubtleCrypto, access: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await subtle.digest('SHA-256', concat(label('share-access'), access)));
}

/** constantTimeEqual compares two equally long byte strings without an early exit. */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  let d = a.length ^ b.length;
  a.forEach((x, i) => {
    d |= x ^ (b[i] ?? 0);
  });
  return d === 0;
}

/**
 * caeadGcmOpen opens g(1) ‖ n(12) ‖ C(32) ‖ ct ‖ tag(16) (spec/01 §4): it refuses every generation byte but 1,
 * recomputes C ‖ Ke = HKDF(K, n, LABEL("caead") ‖ g ‖ len16(label) ‖ label ‖ H(ad), 64), compares C in constant time
 * and decrypts with AES-256-GCM and H(ad) as additional data. ad is used exactly as received (never re-encoded).
 * Every failure is an integrity failure.
 */
export async function caeadGcmOpen(subtle: SubtleCrypto, key: Uint8Array<ArrayBuffer>, purpose: string,
  ad: Uint8Array<ArrayBuffer>, sealed: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  if (sealed.length < gcmOverhead || sealed.length > maxContent + gcmOverhead) {
    throw new ShareError('integrity');
  }
  if (sealed[0] !== generation) {
    throw new ShareError('integrity');
  }
  const nonce = sealed.slice(1, 1 + gcmNonce);
  const adHash = new Uint8Array(await subtle.digest('SHA-256', ad));
  const lbl = encoder.encode(purpose);
  const info = concat(label('caead'), new Uint8Array([generation, lbl.length >> 8, lbl.length & 0xff]), lbl, adHash);
  const okm = await hkdf(subtle, key, nonce, info, 64);
  if (!constantTimeEqual(okm.subarray(0, commitment), sealed.subarray(1 + gcmNonce, 1 + gcmNonce + commitment))) {
    throw new ShareError('integrity');
  }
  const aes = await subtle.importKey('raw', okm.slice(commitment), 'AES-GCM', false, ['decrypt']);
  try {
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: adHash, tagLength: 128 },
      aes, sealed.slice(1 + gcmNonce + commitment)));
  } catch {
    throw new ShareError('integrity');
  }
}
