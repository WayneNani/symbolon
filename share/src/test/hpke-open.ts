/**
 * The recipient side of HPKE suite 1 (RFC 9180 SetupBaseR and one Open), for tests only: the page never opens a
 * submission. It is written separately from src/request/hpke.ts, so a round trip checks the page's sealer against a
 * second implementation in addition to Go's vectors.
 */
const encoder = new TextEncoder();

function cat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) {
    out.set(p, i);
    i += p.length;
  }
  return out;
}

const be16 = (n: number): Uint8Array => new Uint8Array([n >> 8, n & 0xff]);
const kemSuite = cat(encoder.encode('KEM'), be16(0x20));
const suite = cat(encoder.encode('HPKE'), be16(0x20), be16(1), be16(2));
const v1 = encoder.encode('HPKE-v1');

async function hmac(key: Uint8Array, msg: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const subtle = globalThis.crypto.subtle;
  const k = await subtle.importKey('raw', key.length === 0 ? new Uint8Array(32) : cat(key),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, cat(msg)));
}

const extract = (s: Uint8Array, salt: Uint8Array, l: string, ikm: Uint8Array) =>
  hmac(salt, cat(v1, s, encoder.encode(l), ikm));
const expand = async (s: Uint8Array, prk: Uint8Array, l: string, info: Uint8Array, n: number) =>
  (await hmac(prk, cat(be16(n), v1, s, encoder.encode(l), info, new Uint8Array([1])))).slice(0, n);

const pkcs8 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04,
  0x20]);

/** hpkeOpen decrypts ct sealed to the X25519 scalar sk. */
export async function hpkeOpen(sk: Uint8Array, enc: Uint8Array, info: Uint8Array, aad: Uint8Array, ct: Uint8Array):
Promise<Uint8Array<ArrayBuffer>> {
  const subtle = globalThis.crypto.subtle;
  const priv = await subtle.importKey('pkcs8', cat(pkcs8, sk), { name: 'X25519' }, false, ['deriveBits']);
  const base = await subtle.importKey('raw', cat(new Uint8Array([9]), new Uint8Array(31)), { name: 'X25519' }, true, []);
  const pkR = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: base }, priv, 256));
  const pubE = await subtle.importKey('raw', cat(enc), { name: 'X25519' }, true, []);
  const dh = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pubE }, priv, 256));
  const empty = new Uint8Array(0);
  const shared = await expand(kemSuite, await extract(kemSuite, empty, 'eae_prk', dh), 'shared_secret', cat(enc, pkR), 32);
  const ctx = cat(new Uint8Array([0]), await extract(suite, empty, 'psk_id_hash', empty), await extract(suite, empty, 'info_hash', info));
  const secret = await extract(suite, shared, 'secret', empty);
  const key = await subtle.importKey('raw', await expand(suite, secret, 'key', ctx, 32), 'AES-GCM', false, ['decrypt']);
  const nonce = await expand(suite, secret, 'base_nonce', ctx, 12);
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: cat(aad) }, key, cat(ct)));
}
