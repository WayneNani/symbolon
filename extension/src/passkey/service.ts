/**
 * The background's part of passkeys (spec/14 BX-43 to BX-48): it checks who asks, hands the request to the app over a
 * connection of its own and says how it ended. The user confirms in the app only.
 */
import type { Deps } from '../background/service';
import { siteOf, type Site } from '../lib/origin';
import { AppError, expect, type Channel } from '../protocol/channel';
import { passkeyBegin, passkeyFinish } from '../protocol/inner';
import { Session } from '../protocol/session';
import { lost, MAX_REQUEST, pageRequest, PORT, type Outcome, type PageRequest } from './messages';
import type { RelayPort } from './relay';

/** Who sent a message, as the browser says it. */
export interface Sender {
  id?: string;
  tab?: { id?: number };
  frameId?: number;
  origin?: string;
}

/** How long the app may take for each answer before its dialog (BX-44): one that syncs answers a little later. */
const ANSWER_MS = 5000;
/** No further `wake` for this tab and host after "Nicht jetzt" (BX-47). */
const QUIET_MS = 10 * 60_000;

const native: Outcome = { outcome: 'native', response: '' };
const cancelled: Outcome = { outcome: 'cancelled', response: '' };

export const quietKey = (tabId: number, host: string) => `quiet:${String(tabId)}:${host}`;

/** Whether a site can have passkeys at all: https and a name with two labels, which the app demands too (29 PA-7). */
export function passkeySite(site: Site | null): site is Site {
  return site !== null && !site.insecure && /\.[^.]*[a-z][^.]*$/.test(site.host);
}

export class Passkeys {
  constructor(
    private readonly d: Deps,
    private readonly self: string,
  ) {}

  /** The site of a relay that the user switched on, by what the browser says about it (BX-45); null for anyone else. */
  private async site(s: Sender | undefined): Promise<{ tab: number; site: Site } | null> {
    const site = siteOf(s?.origin);
    if (s?.id !== this.self || s.tab?.id === undefined || s.frameId !== 0 || !passkeySite(site)) {
      return null;
    }
    return (await this.d.api.granted(site.host)) ? { tab: s.tab.id, site } : null;
  }

  /** Whether the page has a platform authenticator in Symbolon, without asking the app (BX-48). */
  async capable(s: Sender): Promise<boolean> {
    return (await this.site(s)) !== null && (await this.d.store.load()) !== null && (await this.d.store.verifies());
  }

  /** A relay opened a port: it carries one request, and its end ends the request in the app. */
  connect(port: RelayPort & { name: string; sender?: Sender }): void {
    if (port.name !== PORT) {
      port.disconnect();
      return;
    }
    let ceremony: Ceremony | null = null;
    port.onMessage.addListener((m) => {
      const request = pageRequest(m);
      if (request === null || ceremony !== null) {
        return;
      }
      const c = (ceremony = new Ceremony(this.d, request));
      void c.run(this.site(port.sender)).then((o) => {
        if (!c.gone) {
          port.postMessage(o);
        }
      });
    });
    port.onDisconnect.addListener(() => {
      if (ceremony !== null) {
        ceremony.gone = true;
        ceremony.stop();
      }
    });
  }
}

/** One request of a page. */
class Ceremony {
  /** The page is gone or took its request back. */
  gone = false;
  private channel: Channel | null = null;
  private session: Session | null = null;
  private stopped = false;
  /** The page's time is over. */
  private late = false;
  private accepted = false;

  constructor(
    private readonly d: Deps,
    private readonly r: PageRequest,
  ) {}

  /** Ends the request wherever it stands: the app closes its dialog when its connection ends (BX-44). */
  stop(): void {
    this.stopped = true;
    this.channel?.close();
  }

  async run(asked: Promise<{ tab: number; site: Site } | null>): Promise<Outcome> {
    const deadline = setTimeout(() => {
      this.late = true;
      this.stop();
    }, this.r.timeout);
    try {
      const from = await asked;
      return from === null ? native : await this.ask(from.tab, from.site);
    } catch {
      if (this.late) {
        return cancelled;
      }
      return this.accepted ? lost(this.r.kind) : native;
    } finally {
      clearTimeout(deadline);
      (this.session ?? this.channel)?.close();
    }
  }

  private async ask(tab: number, site: Site): Promise<Outcome> {
    const begin = { op: 'passkey-begin', origin: site.origin, kind: this.r.kind, request: this.r.request } as const;
    if (new TextEncoder().encode(JSON.stringify(begin)).length > MAX_REQUEST) {
      return native;
    }
    try {
      this.session = await this.hello(this.open());
    } catch (error) {
      if (!(error instanceof AppError) || error.code !== 'locked' || !this.r.wake) {
        throw error;
      }
      this.session = await this.hello(await this.wake(quietKey(tab, site.host)));
    }
    const b = passkeyBegin(await this.soon(this.session.call(begin)));
    await this.d.store.saveVerifies(b.verifies);
    if (!b.accepted) {
      return native;
    }
    this.accepted = true;
    const f = passkeyFinish(await this.session.call({ op: 'passkey-finish' }));
    return { outcome: f.result === 'elsewhere' ? 'native' : f.result, response: f.response };
  }

  /** A new connection in place of the last one. */
  private open(): Channel {
    this.channel?.close();
    if (this.stopped) {
      throw new AppError('closed');
    }
    return (this.channel = this.d.channel());
  }

  private async hello(ch: Channel): Promise<Session> {
    const pairing = await this.d.store.load();
    if (pairing === null) {
      throw new AppError('unpaired');
    }
    return this.soon(Session.open(this.d.subtle, this.d.random, ch, pairing, this.d.caller));
  }

  /** Asks the locked app to let the user unlock it (BX-47); the session follows on the same connection. */
  private async wake(quiet: string): Promise<Channel> {
    const until = await this.d.api.sessionGet(quiet);
    if (typeof until === 'number' && this.d.now() < until) {
      throw new AppError('locked');
    }
    const ch = this.open();
    ch.send({ t: 'wake' });
    try {
      await expect(ch, 'awake');
    } catch (error) {
      if (error instanceof AppError && error.code === 'denied') {
        await this.d.api.sessionSet(quiet, this.d.now() + QUIET_MS);
      }
      throw error;
    }
    return ch;
  }

  /** An answer that the app gives at once, or never: then its connection ends. */
  private async soon<T>(answer: Promise<T>): Promise<T> {
    const timer = setTimeout(() => this.channel?.close(), ANSWER_MS);
    try {
      return await answer;
    } finally {
      clearTimeout(timer);
    }
  }
}
