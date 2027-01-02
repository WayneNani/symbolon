/**
 * Outer messages of spec/14 §5. Native messaging hands objects to the extension (the browser parses the JSON), so
 * the check is on the object: exactly the keys of the type, values of the right type and size. Bytes are base64url
 * without padding. The extension sends only its own direction and accepts only the app's.
 */
import { b64, unb64, type Bytes } from './bytes';
import { gcmOverhead } from './crypto';

export class ProtocolError extends Error {
  constructor(message = 'protocol: invalid message') {
    super(message);
    this.name = 'ProtocolError';
  }
}

const maxSafe = Number.MAX_SAFE_INTEGER;
const minBox = gcmOverhead;
const maxResBox = gcmOverhead + 32 * 1024;

/** Error codes of the outer error message. */
export type OuterCode = 'locked' | 'unpaired' | 'busy' | 'rate' | 'denied' | 'invalid' | 'no-app';
const outerCodes: readonly string[] = ['locked', 'unpaired', 'busy', 'rate', 'denied', 'invalid', 'no-app'];

/** Messages the extension sends. */
export type ToApp =
  | { t: 'pair-commit'; commit: Bytes }
  | { t: 'pair-reveal'; pk: Bytes; nonce: Bytes }
  | { t: 'hello'; id: Bytes; nonce: Bytes }
  | { t: 'wake' }
  | { t: 'req'; c: number; box: Bytes };

/** Messages the app sends. */
export type FromApp =
  | { t: 'pair-keys'; pk: Bytes; nonce: Bytes }
  | { t: 'pair-done'; id: Bytes; mac: Bytes }
  | { t: 'hello-ok'; nonce: Bytes }
  | { t: 'awake' }
  | { t: 'res'; c: number; box: Bytes }
  | { t: 'error'; code: OuterCode };

/** The JSON form of a message to the app (keys in the order of the Go encoder). */
export function encode(m: ToApp): Record<string, string | number> {
  switch (m.t) {
    case 'pair-commit':
      return { t: m.t, v: 1, commit: b64(m.commit) };
    case 'pair-reveal':
      return { t: m.t, pk: b64(m.pk), nonce: b64(m.nonce) };
    case 'hello':
      return { t: m.t, v: 1, id: b64(m.id), nonce: b64(m.nonce) };
    case 'wake':
      return { t: m.t, v: 1 };
    case 'req':
      return { t: m.t, c: m.c, box: b64(m.box) };
  }
}

type Obj = Record<string, unknown>;

/** The object of a message whose type decodeFromApp already read (so it is a non-null object). */
function object(v: unknown, keys: readonly string[]): Obj {
  const o = v as Obj;
  const have = Object.keys(o);
  if (have.length !== keys.length || !keys.every((k) => Object.hasOwn(o, k))) {
    throw new ProtocolError();
  }
  return o;
}

function bytes(o: Obj, k: string, min: number, max: number): Bytes {
  const s = o[k];
  const b = typeof s === 'string' ? unb64(s) : null;
  if (b === null || b.length < min || b.length > max) {
    throw new ProtocolError();
  }
  return b;
}

function counter(o: Obj): number {
  const c = o['c'];
  if (typeof c !== 'number' || !Number.isInteger(c) || c < 1 || c > maxSafe) {
    throw new ProtocolError();
  }
  return c;
}

/** Checks a message of the app's direction. */
export function decodeFromApp(v: unknown): FromApp {
  const t = typeof v === 'object' && v !== null ? (v as Obj)['t'] : undefined;
  switch (t) {
    case 'pair-keys': {
      const o = object(v, ['t', 'pk', 'nonce']);
      return { t, pk: bytes(o, 'pk', 32, 32), nonce: bytes(o, 'nonce', 32, 32) };
    }
    case 'pair-done': {
      const o = object(v, ['t', 'id', 'mac']);
      return { t, id: bytes(o, 'id', 16, 16), mac: bytes(o, 'mac', 32, 32) };
    }
    case 'hello-ok': {
      const o = object(v, ['t', 'nonce']);
      return { t, nonce: bytes(o, 'nonce', 32, 32) };
    }
    case 'awake':
      object(v, ['t']);
      return { t };
    case 'res': {
      const o = object(v, ['t', 'c', 'box']);
      return { t, c: counter(o), box: bytes(o, 'box', minBox, maxResBox) };
    }
    case 'error': {
      const o = object(v, ['t', 'code']);
      const code = o['code'];
      if (typeof code !== 'string' || !outerCodes.includes(code)) {
        throw new ProtocolError();
      }
      return { t, code: code as OuterCode };
    }
  }
  throw new ProtocolError();
}
