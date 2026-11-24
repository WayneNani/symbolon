/**
 * Key schedule of request links (spec/18 §4, RL-6, RL-7) and the pin (RL-1), WebCrypto only: PBKDF2-HMAC-SHA-256
 * with 600 000 iterations for the optional password, HKDF-SHA-256, SHA-256.
 */
import { concat, constantTimeEqual, iterations, label } from '../crypto';
import { maxPassword, modePassword, modePlain, RequestError, type Link } from './link';

const encoder = new TextEncoder();

/** passwordKey is P = PBKDF2-HMAC-SHA-256(UTF-8(NFC(password)), LABEL("request-password") ‖ id, 600 000, 32). */
export async function passwordKey(subtle: SubtleCrypto, password: string, id: Uint8Array<ArrayBuffer>):
Promise<Uint8Array<ArrayBuffer>> {
  const pw = encoder.encode(password.normalize('NFC'));
  if (pw.length === 0 || pw.length > maxPassword) {
    throw new RequestError('password');
  }
  const key = await subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
  const salt = concat(label('request-password'), id);
  return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256));
}

export interface Keys {
  /** K_form, the key of the sealed form. */
  form: Uint8Array<ArrayBuffer>;
  /** A, the access secret sent with the fetch and the submission. */
  access: Uint8Array<ArrayBuffer>;
}

/** deriveKeys runs the key schedule RL-6, RL-7. A password link needs a password; a plain link refuses one. */
export async function deriveKeys(subtle: SubtleCrypto, link: Link, password: string): Promise<Keys> {
  let ikm = link.key;
  if (link.password) {
    ikm = concat(link.key, await passwordKey(subtle, password, link.id));
  } else if (password !== '') {
    throw new RequestError('password');
  }
  const mode = link.password ? modePassword : modePlain;
  const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const okm = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: link.id,
    info: concat(label('request-key'), new Uint8Array([mode])) }, key, 512));
  return { form: okm.slice(0, 32), access: okm.slice(32) };
}

async function sha256(subtle: SubtleCrypto, b: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await subtle.digest('SHA-256', b));
}

/** checkPin compares H(LABEL("request-pin") ‖ H(terms) ‖ H(form)) with the link's pin (RL-1). */
export async function checkPin(subtle: SubtleCrypto, link: Link, terms: Uint8Array<ArrayBuffer>,
  form: Uint8Array<ArrayBuffer>): Promise<void> {
  const pin = await sha256(subtle, concat(label('request-pin'), await sha256(subtle, terms), await sha256(subtle, form)));
  if (!constantTimeEqual(pin, link.pin)) {
    throw new RequestError('pin');
  }
}

/** verifier is V = H(LABEL("request-access") ‖ A) (only for tests: the server computes it). */
export async function verifier(subtle: SubtleCrypto, access: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return sha256(subtle, concat(label('request-access'), access));
}
