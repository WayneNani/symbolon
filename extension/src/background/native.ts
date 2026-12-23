/** A Channel over a native-messaging port (spec/14 §2): every message of the app is checked before it is used. */
import { AppError, type Channel } from '../protocol/channel';
import { decodeFromApp, encode, type FromApp, type ToApp } from '../protocol/wire';
import type { Port } from './api';

export class PortChannel implements Channel {
  private readonly inbox: FromApp[] = [];
  private readonly waiters: { resolve: (m: FromApp) => void; reject: (e: Error) => void }[] = [];
  private failure: Error | null = null;
  private heard = false;

  constructor(private readonly port: Port) {
    port.onMessage.addListener((message) => {
      this.heard = true;
      if (this.failure !== null) {
        return; // nothing counts after a message outside the schema
      }
      let m: FromApp;
      try {
        m = decodeFromApp(message);
      } catch (error) {
        this.fail(error as Error);
        return;
      }
      const w = this.waiters.shift();
      if (w === undefined) {
        this.inbox.push(m);
      } else {
        w.resolve(m);
      }
    });
    port.onDisconnect.addListener(() => {
      // A host that ends without a word was not found or not allowed: the app is out of reach.
      this.fail(new AppError(this.heard ? 'closed' : 'no-app'));
    });
  }

  send(m: ToApp): void {
    if (this.failure === null) {
      this.port.postMessage(encode(m));
    }
  }

  receive(): Promise<FromApp> {
    const m = this.inbox.shift();
    if (m !== undefined) {
      return Promise.resolve(m);
    }
    if (this.failure !== null) {
      return Promise.reject(this.failure);
    }
    return new Promise((resolve, reject) => {
      this.waiters.push({ resolve, reject });
    });
  }

  close(): void {
    this.fail(new AppError('closed'));
    this.port.disconnect();
  }

  get closed(): boolean {
    return this.failure !== null;
  }

  private fail(error: Error): void {
    if (this.failure !== null) {
      return;
    }
    this.failure = error;
    for (const w of this.waiters.splice(0)) {
      w.reject(error);
    }
  }
}
