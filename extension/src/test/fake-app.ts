/**
 * The app's side of spec/14 §3–§6 in TypeScript, for tests only: it runs the same constructions as
 * internal/vaultapp (cross-checked by the vectors) and answers requests with what a test sets.
 */
import { b64, concat, equalBytes, utf8, type Bytes } from '../protocol/bytes';
import { AppError, type Channel } from '../protocol/channel';
import { codes, commit, generateKeyPair, open, pairConfirm, pairKey, seal, sessionKeys, shared, transcript } from '../protocol/crypto';
import { decodeFromApp, encode, type FromApp, type ToApp } from '../protocol/wire';
import { random, subtle } from './helpers';

/** A pair of channels: what one side sends the other receives, as JSON objects (like the browser's port). */
export class Pipe {
  private readonly toApp: unknown[] = [];
  private readonly toExt: unknown[] = [];
  private appWaiters: ((m: unknown) => void)[] = [];
  private extWaiters: ((m: unknown) => void)[] = [];
  private fail: (e: Error) => void = () => undefined;
  private readonly ended = new Promise<never>((_, reject) => {
    this.fail = reject;
  });
  /** The extension's end. */
  readonly ext: Channel & { closed: boolean } = {
    closed: false,
    send: (m: ToApp) => {
      this.deliver(this.toApp, this.appWaiters, JSON.parse(JSON.stringify(encode(m))));
    },
    receive: async () => decodeFromApp(await Promise.race([this.take(this.toExt, this.extWaiters), this.ended])),
    close: () => {
      this.end();
    },
  };

  constructor() {
    this.ended.catch(() => undefined);
  }

  /** The connection ends, from either side. */
  end(): void {
    this.ext.closed = true;
    this.fail(new AppError('closed'));
  }

  get closed(): boolean {
    return this.ext.closed;
  }

  sendToExt(m: unknown): void {
    this.deliver(this.toExt, this.extWaiters, m);
  }

  takeFromExt(): Promise<Record<string, unknown>> {
    return this.take(this.toApp, this.appWaiters) as Promise<Record<string, unknown>>;
  }

  private deliver(queue: unknown[], waiters: ((m: unknown) => void)[], m: unknown): void {
    const w = waiters.shift();
    if (w === undefined) {
      queue.push(m);
    } else {
      w(m);
    }
  }

  private take(queue: unknown[], waiters: ((m: unknown) => void)[]): Promise<unknown> {
    if (queue.length > 0) {
      return Promise.resolve(queue.shift());
    }
    return new Promise((resolve) => waiters.push(resolve));
  }
}

function bytes(o: Record<string, unknown>, k: string): Bytes {
  const s = o[k];
  if (typeof s !== 'string') {
    throw new Error(`fake app: ${k}`);
  }
  const b = Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0));
  return new Uint8Array(b);
}

/** The app: pairs (the "user" types the right code unless told otherwise) and serves sessions. */
export class FakeApp {
  key: Bytes | null = null;
  id: Bytes = random(16);
  codeA = '';
  /** What the user types into the app; null types the extension's code. */
  typed: string | null = null;
  /** Answers per op: an ok object or an error code, also later as a promise. */
  answers = new Map<string, unknown>();
  /** Requests the app received. */
  readonly requests: Record<string, unknown>[] = [];

  /** Runs one pairing on the pipe. */
  async pair(pipe: Pipe, caller: string, typedCodeE?: (codeE: string) => string): Promise<void> {
    const c = bytes(await pipe.takeFromExt(), 'commit');
    const a = await generateKeyPair(subtle);
    const na = random(32);
    pipe.sendToExt({ t: 'pair-keys', pk: b64(a.publicKey), nonce: b64(na) });
    const reveal = await pipe.takeFromExt();
    const epk = bytes(reveal, 'pk');
    const ne = bytes(reveal, 'nonce');
    if (!equalBytes(await commit(subtle, epk, ne), c)) {
      pipe.sendToExt({ t: 'error', code: 'denied' });
      return;
    }
    const th = await transcript(subtle, caller, c, a.publicKey, na, epk, ne);
    const { codeE, codeA } = await codes(subtle, th);
    const typed = typedCodeE?.(codeE) ?? codeE;
    if (typed !== codeE) {
      pipe.sendToExt({ t: 'error', code: 'denied' });
      return;
    }
    this.key = await pairKey(subtle, await shared(subtle, a.privateKey, epk), th);
    this.codeA = codeA;
    pipe.sendToExt({ t: 'pair-done', id: b64(this.id), mac: b64(await pairConfirm(subtle, this.key, this.id, th)) });
  }

  /** Serves one session: hello, then requests until the pipe runs dry (stop()). */
  async serve(pipe: Pipe, caller: string, count = Infinity): Promise<void> {
    const hello = await pipe.takeFromExt();
    if (this.key === null || !equalBytes(bytes(hello, 'id'), this.id)) {
      pipe.sendToExt({ t: 'error', code: 'unpaired' });
      return;
    }
    const na = random(32);
    pipe.sendToExt({ t: 'hello-ok', nonce: b64(na) });
    const keys = await sessionKeys(subtle, this.key, this.id, caller, bytes(hello, 'nonce'), na);
    for (let i = 0; i < count; i++) {
      const req = await pipe.takeFromExt();
      const c = req['c'] as number;
      const r = JSON.parse(new TextDecoder().decode(await open(subtle, keys.e2a, 'request', this.id, c, bytes(req, 'box')))) as Record<string, unknown>;
      this.requests.push(r);
      const a = (await this.answers.get(r['op'] as string)) ?? {};
      const body = typeof a === 'string' ? { error: a } : { ok: a };
      pipe.sendToExt({ t: 'res', c, box: b64(await seal(subtle, keys.a2e, 'response', this.id, c, utf8(JSON.stringify(body)), random)) });
    }
  }
}

/** A message of the app's direction as the extension would get it. */
export function fromApp(m: unknown): FromApp {
  return decodeFromApp(m);
}

export { concat };
