/**
 * Link format, terms and form of request links (spec/18 §3, §4): the parsing rules RL-5, RL-8 and RL-9, identical to
 * core/requestlink. All parameters are constants of format v1; nothing here is read from the server.
 */
import { decode, exactMap, type Value } from '../cbor';
import { decodeBase64url, parseMode } from '../link';

export { modeEmail, modeEmailPassword, modeOf, modePassword, modePlain } from '../link';
export const fragmentLength = 108;
export const maxPassword = 1024;
export const maxSubmissions = 10;
export const maxLifetime = 30 * 24 * 60 * 60;
export const maxTerms = 256;
export const kemX25519 = 1;
export const maxPurpose = 1000;
export const maxName = 200;
export const maxFields = 16;
export const maxForm = 4096;
export const padBlock = 256;
export const maxValue = 8192;
export const maxPayload = 16384;
export const gcmOverhead = 61; // g ‖ n ‖ C ‖ tag of CAEAD-GCM (spec/01 §4)
export const maxBlob = maxForm + gcmOverhead;

/** The kinds of failure the page distinguishes (the error classes of spec/test-vectors/request-link.json). */
export type Failure = 'link' | 'password' | 'terms' | 'form' | 'integrity' | 'pin' | 'payload';

export class RequestError extends Error {
  constructor(readonly failure: Failure) {
    super(`request link: ${failure}`);
    this.name = 'RequestError';
  }
}

export interface Link {
  id: Uint8Array<ArrayBuffer>;
  key: Uint8Array<ArrayBuffer>;
  password: boolean;
  /** the submitter confirms an email address with a mailed code (spec/18 §10); absent means false. */
  email?: boolean;
  pin: Uint8Array<ArrayBuffer>;
}

export interface Terms {
  password: boolean;
  created: number;
  expires: number;
  maxSubmissions: number;
}

export interface Field {
  name: string;
  concealed: boolean;
}

export interface Form {
  pk: Uint8Array<ArrayBuffer>;
  purpose: string;
  fields: Field[];
}

/** parseFragment parses the URL fragment (without "#"): base64url(mode ‖ id ‖ K_link ‖ pin), RL-5. */
export function parseFragment(fragment: string): Link {
  if (fragment.length !== fragmentLength) {
    throw new RequestError('link');
  }
  let b: Uint8Array<ArrayBuffer>;
  try {
    b = decodeBase64url(fragment);
  } catch {
    throw new RequestError('link');
  }
  const bits = parseMode(b[0]);
  if (bits === null) {
    throw new RequestError('link');
  }
  return { id: b.slice(1, 17), key: b.slice(17, 49), ...bits, pin: b.slice(49) };
}

function uint(v: Value | undefined): number {
  if (typeof v !== 'number') {
    throw new RequestError('terms');
  }
  return v;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** parseTerms decodes the terms strictly and checks them against the link (RL-8, 18 §4). */
export function parseTerms(b: Uint8Array, link: Link): Terms {
  if (b.length > maxTerms) {
    throw new RequestError('terms');
  }
  let m: Map<string, Value>;
  try {
    m = exactMap(decode(b), ['v', 'id', 'password', 'created', 'expires', 'max_submissions']);
  } catch {
    throw new RequestError('terms');
  }
  const id = m.get('id');
  const password = m.get('password');
  const terms = { password: password === true, created: uint(m.get('created')), expires: uint(m.get('expires')),
    maxSubmissions: uint(m.get('max_submissions')) };
  if (uint(m.get('v')) !== 1 || !(id instanceof Uint8Array) || !equalBytes(id, link.id) ||
    typeof password !== 'boolean' || password !== link.password) {
    throw new RequestError('terms');
  }
  if (terms.maxSubmissions < 1 || terms.maxSubmissions > maxSubmissions || terms.expires <= terms.created ||
    terms.expires - terms.created > maxLifetime) {
    throw new RequestError('terms');
  }
  return terms;
}

function text(v: Value | undefined, limit: number): string {
  if (typeof v !== 'string' || v === '' || new TextEncoder().encode(v).length > limit || v.normalize('NFC') !== v) {
    throw new RequestError('form');
  }
  return v;
}

/**
 * parseForm decodes the decrypted form strictly (RL-9): suite 1, a 32-byte key (its order is checked when the page
 * seals: WebCrypto refuses a small-order point), purpose and 1…16 uniquely named fields, zero padding.
 */
export function parseForm(b: Uint8Array): Form {
  let m: Map<string, Value>;
  try {
    m = exactMap(decode(b), ['v', 'kem', 'pk', 'purpose', 'fields', 'pad']);
  } catch {
    throw new RequestError('form');
  }
  const pk = m.get('pk');
  const fields = m.get('fields');
  const pad = m.get('pad');
  if (b.length > maxForm || m.get('v') !== 1 || m.get('kem') !== kemX25519 || !(pk instanceof Uint8Array) ||
    pk.length !== 32 || !Array.isArray(fields) || fields.length < 1 || fields.length > maxFields ||
    !(pad instanceof Uint8Array) || pad.some((x) => x !== 0)) {
    throw new RequestError('form');
  }
  const purpose = text(m.get('purpose'), maxPurpose);
  const seen = new Set<string>();
  const out: Field[] = fields.map((f) => {
    let fm: Map<string, Value>;
    try {
      fm = exactMap(f, ['name', 'concealed']);
    } catch {
      throw new RequestError('form');
    }
    const concealed = fm.get('concealed');
    const name = text(fm.get('name'), maxName);
    if (typeof concealed !== 'boolean' || seen.has(name)) {
      throw new RequestError('form');
    }
    seen.add(name);
    return { name, concealed };
  });
  return { pk: pk.slice(), purpose, fields: out };
}
