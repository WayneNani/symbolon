/** The extension's side of a session (spec/14 §4): hello, then requests with counters, one at a time. */
import { utf8, type Bytes } from './bytes';
import { AppError, expect, type Channel } from './channel';
import { open, seal, sessionKeys } from './crypto';
import { parseAnswer, type Request } from './inner';
import type { Pairing } from './pairing';
import { ProtocolError } from './wire';

const decoder = new TextDecoder('utf-8', { fatal: true });

/** The JSON of a request with exactly the keys of its operation. */
export function encodeRequest(r: Request): string {
  return JSON.stringify(r);
}

export class Session {
  private c = 0;
  private queue: Promise<unknown> = Promise.resolve();

  private constructor(
    private readonly subtle: SubtleCrypto,
    private readonly random: (n: number) => Bytes,
    private readonly ch: Channel,
    private readonly id: Bytes,
    private readonly e2a: Bytes,
    private readonly a2e: Bytes,
  ) {}

  /** Sends hello and derives the session keys from the app's fresh nonce. */
  static async open(subtle: SubtleCrypto, random: (n: number) => Bytes, ch: Channel, p: Pairing, caller: string): Promise<Session> {
    const ne = random(32);
    ch.send({ t: 'hello', id: p.id, nonce: ne });
    const ok = await expect(ch, 'hello-ok');
    const keys = await sessionKeys(subtle, p.key, p.id, caller, ne, ok.nonce);
    return new Session(subtle, random, ch, p.id, keys.e2a, keys.a2e);
  }

  /** Sends one request after the previous one was answered and returns the ok object of the answer. */
  call(r: Request): Promise<Record<string, unknown>> {
    const next = this.queue.then(() => this.exchange(r));
    this.queue = next.catch(() => undefined);
    return next;
  }

  private async exchange(r: Request): Promise<Record<string, unknown>> {
    const c = ++this.c;
    const box = await seal(this.subtle, this.e2a, 'request', this.id, c, utf8(encodeRequest(r)), this.random);
    this.ch.send({ t: 'req', c, box });
    const res = await expect(this.ch, 'res');
    if (res.c !== c) {
      throw new AppError('invalid');
    }
    let text: string;
    try {
      text = decoder.decode(await open(this.subtle, this.a2e, 'response', this.id, c, res.box));
    } catch {
      throw new ProtocolError('protocol: answer does not open');
    }
    return parseAnswer(text);
  }

  /** Drops the session keys. */
  close(): void {
    this.e2a.fill(0);
    this.a2e.fill(0);
    this.ch.close();
  }
}
