/** Inner requests and answers of spec/14 §6 (JSON inside the session boxes). */
import { ProtocolError } from './wire';

export type Request =
  | { op: 'status' }
  | { op: 'candidates'; origin: string }
  | { op: 'login'; origin: string; id: string }
  | { op: 'totp'; origin: string; id: string }
  | { op: 'save'; origin: string; title: string; username: string; password: string }
  | { op: 'update'; origin: string; id: string; password: string }
  | { op: 'unpair' }
  | { op: 'passkey-begin'; origin: string; kind: PasskeyKind; request: string }
  | { op: 'passkey-finish' };

/** What a page asks for: a new passkey, or a sign-in with one. */
export type PasskeyKind = 'create' | 'get';

/** How passkey-finish ended; only "done" has a response. */
const passkeyResults = ['done', 'elsewhere', 'cancelled', 'exists'] as const;
export type PasskeyResult = (typeof passkeyResults)[number];

export type AnswerCode = 'locked' | 'not-found' | 'invalid' | 'rate' | 'unavailable' | 'integrity' | 'withheld' | 'unknown';
const answerCodes: readonly string[] = ['locked', 'not-found', 'invalid', 'rate', 'unavailable', 'integrity', 'withheld', 'unknown'];

export interface Candidate {
  id: string;
  title: string;
  username: string;
  totp: boolean;
}

/** An answer that names an error. */
export class AnswerError extends Error {
  constructor(readonly code: AnswerCode) {
    super(`answer: ${code}`);
    this.name = 'AnswerError';
  }
}

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function keysAre(o: Obj, keys: readonly string[]): boolean {
  const have = Object.keys(o);
  return have.length === keys.length && keys.every((k) => Object.hasOwn(o, k));
}

/** Parses an answer: the ok object, or an AnswerError for {"error": code}, or a ProtocolError. */
export function parseAnswer(text: string): Obj {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw new ProtocolError();
  }
  if (!isObj(v)) {
    throw new ProtocolError();
  }
  if (keysAre(v, ['error'])) {
    const code = v['error'];
    if (typeof code === 'string' && answerCodes.includes(code)) {
      throw new AnswerError(code as AnswerCode);
    }
    throw new ProtocolError();
  }
  if (!keysAre(v, ['ok']) || !isObj(v['ok'])) {
    throw new ProtocolError();
  }
  return v['ok'];
}

function str(o: Obj, k: string): string {
  const s = o[k];
  if (typeof s !== 'string') {
    throw new ProtocolError();
  }
  return s;
}

function bool(o: Obj, k: string): boolean {
  const b = o[k];
  if (typeof b !== 'boolean') {
    throw new ProtocolError();
  }
  return b;
}

function exact(o: Obj, keys: readonly string[]): Obj {
  if (!keysAre(o, keys)) {
    throw new ProtocolError();
  }
  return o;
}

/** The logins of a page, whether a passkey fits it, and whether the app can verify the user (BX-48). */
export interface Candidates {
  items: Candidate[];
  passkey: boolean;
  verifies: boolean;
}

export function candidates(ok: Obj): Candidates {
  const o = exact(ok, ['items', 'passkey', 'verifies']);
  const items = o['items'];
  if (!Array.isArray(items) || items.length > 50) {
    throw new ProtocolError();
  }
  const logins = items.map((item: unknown) => {
    if (!isObj(item)) {
      throw new ProtocolError();
    }
    const c = exact(item, ['id', 'title', 'username', 'totp']);
    return { id: str(c, 'id'), title: str(c, 'title'), username: str(c, 'username'), totp: bool(c, 'totp') };
  });
  return { items: logins, passkey: bool(o, 'passkey'), verifies: bool(o, 'verifies') };
}

export function login(ok: Obj): { username: string; password: string } {
  const o = exact(ok, ['username', 'password']);
  return { username: str(o, 'username'), password: str(o, 'password') };
}

export function totp(ok: Obj): { code: string; validFor: number } {
  const o = exact(ok, ['code', 'validFor']);
  const validFor = o['validFor'];
  if (typeof validFor !== 'number') {
    throw new ProtocolError();
  }
  return { code: str(o, 'code'), validFor };
}

export function saved(ok: Obj): string {
  return str(exact(ok, ['id']), 'id');
}

export function updated(ok: Obj): boolean {
  return bool(exact(ok, ['changed']), 'changed');
}

export function empty(ok: Obj): void {
  exact(ok, []);
}

/** Whether the app takes a passkey request (BX-44), and whether it can verify the user. */
export function passkeyBegin(ok: Obj): { accepted: boolean; verifies: boolean } {
  const o = exact(ok, ['accepted', 'verifies']);
  return { accepted: bool(o, 'accepted'), verifies: bool(o, 'verifies') };
}

export function passkeyFinish(ok: Obj): { result: PasskeyResult; response: string } {
  const o = exact(ok, ['result', 'response']);
  const result = passkeyResults.find((r) => r === o['result']);
  if (result === undefined) {
    throw new ProtocolError();
  }
  return { result, response: str(o, 'response') };
}
