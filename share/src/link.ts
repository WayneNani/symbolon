/**
 * Link format, meta and content of share links (spec/08 §2, §4): the parsing rules SL-5, SL-8 and SL-9, identical
 * to core/sharelink, with the email modes of spec/18 §10 (MC-1). All parameters are constants of format v1; nothing
 * here is read from the server (SL-2).
 */
import { decode, exactMap, type Value } from './cbor';

export const modePlain = 0x01;
export const modePassword = 0x02;
export const modeEmail = 0x03;
export const modeEmailPassword = 0x04;
export const fragmentLength = 66;
export const maxPassword = 1024;
export const maxViews = 100;
export const maxLifetime = 30 * 24 * 60 * 60;
export const maxMeta = 256;
export const maxTitle = 200;
export const maxName = 200;
export const maxValue = 16384;
export const maxFields = 32;
export const maxContent = 65536;

/** The kinds of failure the page distinguishes (the error classes of spec/test-vectors/share-link.json). */
export type Failure = 'link' | 'password' | 'meta' | 'content' | 'integrity';

export class ShareError extends Error {
  constructor(readonly failure: Failure) {
    super(`share link: ${failure}`);
    this.name = 'ShareError';
  }
}

export interface Link {
  id: Uint8Array<ArrayBuffer>;
  key: Uint8Array<ArrayBuffer>;
  password: boolean;
  /** the recipient confirms an email address with a mailed code (spec/18 §10); absent means false. */
  email?: boolean;
}

/** modeOf is the mode byte of a link (SL-5, MC-1): the password bit, plus 2 with email. */
export function modeOf(link: { password: boolean; email?: boolean }): number {
  return (link.password ? modePassword : modePlain) + (link.email === true ? modeEmail - modePlain : 0);
}

export interface Meta {
  password: boolean;
  created: number;
  expires: number;
  maxViews: number;
}

export interface Field {
  name: string;
  value: string;
  concealed: boolean;
}

export interface Content {
  title: string;
  fields: Field[];
}

const base64url = /^[A-Za-z0-9_-]+$/;
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** decodeBase64url decodes unpadded base64url strictly: the unused trailing bits must be zero. */
export function decodeBase64url(s: string): Uint8Array<ArrayBuffer> {
  if (!base64url.test(s) || s.length % 4 === 1) {
    throw new ShareError('link');
  }
  const out = new Uint8Array(Math.floor((s.length * 6) / 8));
  let acc = 0;
  let bits = 0;
  let j = 0;
  for (const ch of s) {
    acc = (acc << 6) | alphabet.indexOf(ch);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[j++] = (acc >> bits) & 0xff;
    }
  }
  if ((acc & ((1 << bits) - 1)) !== 0) {
    throw new ShareError('link');
  }
  return out;
}

/** parseMode returns the password and email bits of a mode byte (MC-1); an unknown mode is a broken link. */
export function parseMode(mode: number | undefined): { password: boolean; email: boolean } | null {
  if (mode === undefined || mode < modePlain || mode > modeEmailPassword) {
    return null;
  }
  return { password: mode % 2 === 0, email: mode >= modeEmail };
}

/** parseFragment parses the URL fragment (without "#"): base64url(mode ‖ id ‖ K_link), SL-5. */
export function parseFragment(fragment: string): Link {
  if (fragment.length !== fragmentLength) {
    throw new ShareError('link');
  }
  const b = decodeBase64url(fragment);
  const bits = parseMode(b[0]);
  if (bits === null) {
    throw new ShareError('link');
  }
  return { id: b.slice(1, 17), key: b.slice(17), ...bits };
}

function uint(v: Value | undefined): number {
  if (typeof v !== 'number') {
    throw new ShareError('meta');
  }
  return v;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** parseMeta decodes the meta strictly and checks it against the link (SL-8). */
export function parseMeta(b: Uint8Array, link: Link): Meta {
  if (b.length > maxMeta) {
    throw new ShareError('meta');
  }
  let m: Map<string, Value>;
  try {
    m = exactMap(decode(b), ['v', 'id', 'password', 'created', 'expires', 'max_views']);
  } catch {
    throw new ShareError('meta');
  }
  const id = m.get('id');
  const password = m.get('password');
  const meta = { password: password === true, created: uint(m.get('created')), expires: uint(m.get('expires')),
    maxViews: uint(m.get('max_views')) };
  if (uint(m.get('v')) !== 1 || !(id instanceof Uint8Array) || !equalBytes(id, link.id) ||
    typeof password !== 'boolean' || password !== link.password) {
    throw new ShareError('meta');
  }
  if (meta.maxViews < 1 || meta.maxViews > maxViews || meta.expires <= meta.created ||
    meta.expires - meta.created > maxLifetime) {
    throw new ShareError('meta');
  }
  return meta;
}

function text(v: Value | undefined, limit: number): string {
  if (typeof v !== 'string' || new TextEncoder().encode(v).length > limit || v.normalize('NFC') !== v) {
    throw new ShareError('content');
  }
  return v;
}

/** parseContent decodes the decrypted content strictly (SL-9). */
export function parseContent(b: Uint8Array): Content {
  let m: Map<string, Value>;
  try {
    m = exactMap(decode(b), ['v', 'title', 'fields', 'pad']);
  } catch {
    throw new ShareError('content');
  }
  const fields = m.get('fields');
  const pad = m.get('pad');
  if (m.get('v') !== 1 || !Array.isArray(fields) || fields.length < 1 || fields.length > maxFields ||
    !(pad instanceof Uint8Array) || pad.some((x) => x !== 0)) {
    throw new ShareError('content');
  }
  const title = text(m.get('title'), maxTitle);
  const out: Field[] = fields.map((f) => {
    let fm: Map<string, Value>;
    try {
      fm = exactMap(f, ['name', 'value', 'concealed']);
    } catch {
      throw new ShareError('content');
    }
    const concealed = fm.get('concealed');
    if (typeof concealed !== 'boolean') {
      throw new ShareError('content');
    }
    return { name: text(fm.get('name'), maxName), value: text(fm.get('value'), maxValue), concealed };
  });
  return { title, fields: out };
}
