/**
 * The constructions of spec/14 §3 and §4 with WebCrypto only: X25519, SHA-256, HKDF-SHA-256, HMAC-SHA-256 (MAC of
 * spec/01 §2) and CAEAD-GCM (spec/01 §4). The subtle crypto object is passed in, so tests run the same code against
 * Node's WebCrypto and the vectors of spec/test-vectors/browser-ext.json.
 */
import { concat, label, len16, u64be, utf8, type Bytes } from './bytes';

/** The generation byte g in front of every CAEAD-GCM output (spec/01 §1.1); the extension knows only generation 1. */
const generation = 1;
const gcmNonce = 12;
const commitment = 32;
export const gcmOverhead = 1 + gcmNonce + commitment + 16;

export class CryptoError extends Error {
  constructor() {
    super('crypto: authentication failed');
    this.name = 'CryptoError';
  }
}

export async function sha256(subtle: SubtleCrypto, ...parts: Uint8Array[]): Promise<Bytes> {
  return new Uint8Array(await subtle.digest('SHA-256', concat(...parts)));
}

/** HKDF-SHA-256 from raw input keying material or from a (non-extractable) HKDF key. */
export async function hkdf(subtle: SubtleCrypto, ikm: Bytes | CryptoKey, salt: Bytes, info: Bytes, bytes: number): Promise<Bytes> {
  const key = ikm instanceof Uint8Array ? await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']) : ikm;
  return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, bytes * 8));
}

/** MAC(key, label, msg) = HMAC-SHA-256(key, LABEL("mac") ‖ len16(label) ‖ label ‖ H(msg)) (spec/01 §2). */
export async function mac(subtle: SubtleCrypto, key: Bytes, purpose: string, msg: Bytes): Promise<Bytes> {
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const data = concat(label('mac'), len16(utf8(purpose)), await sha256(subtle, msg));
  return new Uint8Array(await subtle.sign('HMAC', k, data));
}

/** An ephemeral X25519 key pair of one pairing; the private key never leaves WebCrypto. */
export interface KeyPair {
  privateKey: CryptoKey;
  publicKey: Bytes;
}

export async function generateKeyPair(subtle: SubtleCrypto): Promise<KeyPair> {
  const pair = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
  return { privateKey: pair.privateKey, publicKey: new Uint8Array(await subtle.exportKey('raw', pair.publicKey)) };
}

/**
 * X25519(private, peer); a peer key of the wrong size or of small order is a CryptoError (WebCrypto refuses the
 * all-zero output of a small-order point with an OperationError).
 */
export async function shared(subtle: SubtleCrypto, privateKey: CryptoKey, peer: Bytes): Promise<Bytes> {
  if (peer.length !== 32) {
    throw new CryptoError();
  }
  try {
    const pk = await subtle.importKey('raw', peer, { name: 'X25519' }, true, []);
    return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pk }, privateKey, 256));
  } catch {
    throw new CryptoError();
  }
}

/** commit = H(LABEL("ext-pair-commit") ‖ e_pk ‖ n_e) (BX-10). */
export function commit(subtle: SubtleCrypto, pk: Bytes, nonce: Bytes): Promise<Bytes> {
  return sha256(subtle, label('ext-pair-commit'), pk, nonce);
}

/** th = H(LABEL("ext-pair") ‖ len16(caller) ‖ caller ‖ commit ‖ a_pk ‖ n_a ‖ e_pk ‖ n_e) (BX-10). */
export function transcript(subtle: SubtleCrypto, caller: string, c: Bytes, aPk: Bytes, aNonce: Bytes, ePk: Bytes, eNonce: Bytes): Promise<Bytes> {
  return sha256(subtle, label('ext-pair'), len16(utf8(caller)), c, aPk, aNonce, ePk, eNonce);
}

/** code_e (8 digits) and code_a (6 digits) of a transcript (BX-10). */
export async function codes(subtle: SubtleCrypto, th: Bytes): Promise<{ codeE: string; codeA: string }> {
  const s = await hkdf(subtle, th, new Uint8Array(0), label('ext-pair-sas'), 16);
  const view = new DataView(s.buffer);
  const e = view.getBigUint64(0) % 100_000_000n;
  const a = view.getBigUint64(8) % 1_000_000n;
  return { codeE: e.toString().padStart(8, '0'), codeA: a.toString().padStart(6, '0') };
}

/** K_pair = HKDF(shared, th, LABEL("ext-pair-key"), 32) (BX-10). */
export function pairKey(subtle: SubtleCrypto, sharedSecret: Bytes, th: Bytes): Promise<Bytes> {
  return hkdf(subtle, sharedSecret, th, label('ext-pair-key'), 32);
}

/** MAC(K_pair, "ext-pair-confirm", id ‖ th) (BX-10). */
export function pairConfirm(subtle: SubtleCrypto, key: Bytes, id: Bytes, th: Bytes): Promise<Bytes> {
  return mac(subtle, key, 'ext-pair-confirm', concat(id, th));
}

/** The keys of one session (BX-14): HKDF(K_pair, n_e ‖ n_a, LABEL("ext-session") ‖ id ‖ len16(caller) ‖ caller, 64). */
export async function sessionKeys(subtle: SubtleCrypto, key: Bytes | CryptoKey, id: Bytes, caller: string, eNonce: Bytes, aNonce: Bytes):
Promise<{ e2a: Bytes; a2e: Bytes }> {
  const okm = await hkdf(subtle, key, concat(eNonce, aNonce), concat(label('ext-session'), id, len16(utf8(caller))), 64);
  return { e2a: okm.slice(0, 32), a2e: okm.slice(32) };
}

async function caeadKeys(subtle: SubtleCrypto, key: Bytes, nonce: Bytes, purpose: string, ad: Bytes): Promise<{ c: Bytes; adHash: Bytes; aes: CryptoKey }> {
  const adHash = await sha256(subtle, ad);
  const okm = await hkdf(subtle, key, nonce, concat(label('caead'), Uint8Array.of(generation), len16(utf8(purpose)), adHash), 64);
  const aes = await subtle.importKey('raw', okm.slice(commitment), 'AES-GCM', false, ['encrypt', 'decrypt']);
  return { c: okm.slice(0, commitment), adHash, aes };
}

/** CAEAD-GCM seal with the given 12-byte nonce: g ‖ n ‖ C ‖ ct ‖ tag (spec/01 §4). */
export async function caeadSealNonce(subtle: SubtleCrypto, key: Bytes, purpose: string, ad: Bytes, pt: Bytes, nonce: Bytes): Promise<Bytes> {
  const k = await caeadKeys(subtle, key, nonce, purpose, ad);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: k.adHash, tagLength: 128 }, k.aes, pt));
  return concat(Uint8Array.of(generation), nonce, k.c, ct);
}

/** CAEAD-GCM open; every failure is a CryptoError, also a generation byte other than 1 (spec/01 CA-2). */
export async function caeadOpen(subtle: SubtleCrypto, key: Bytes, purpose: string, ad: Bytes, sealed: Bytes): Promise<Bytes> {
  if (sealed.length < gcmOverhead) {
    throw new CryptoError();
  }
  if (sealed[0] !== generation) {
    throw new CryptoError();
  }
  const nonce = sealed.slice(1, 1 + gcmNonce);
  const k = await caeadKeys(subtle, key, nonce, purpose, ad);
  let d = 0;
  k.c.forEach((x, i) => {
    d |= x ^ (sealed[1 + gcmNonce + i] ?? 0);
  });
  if (d !== 0) {
    throw new CryptoError();
  }
  try {
    return new Uint8Array(
      await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: k.adHash, tagLength: 128 }, k.aes, sealed.slice(1 + gcmNonce + commitment)),
    );
  } catch {
    throw new CryptoError();
  }
}

/** The associated data of a session box: id ‖ u64be(c) (BX-14). */
export function boxAD(id: Bytes, c: number): Bytes {
  return concat(id, u64be(c));
}

export function seal(subtle: SubtleCrypto, key: Bytes, dir: 'request' | 'response', id: Bytes, c: number, pt: Bytes, random: (n: number) => Bytes): Promise<Bytes> {
  return caeadSealNonce(subtle, key, `ext-${dir}`, boxAD(id, c), pt, random(gcmNonce));
}

export function open(subtle: SubtleCrypto, key: Bytes, dir: 'request' | 'response', id: Bytes, c: number, box: Bytes): Promise<Bytes> {
  return caeadOpen(subtle, key, `ext-${dir}`, boxAD(id, c), box);
}
