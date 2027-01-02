/** A page with passkeys switched on: page script, relay and background joined as in the browser, for the passkey tests. */
import { vi } from 'vitest';
import { PORT } from '../passkey/messages';
import { install } from '../passkey/page';
import { relay, type RelayPort, type Runtime } from '../passkey/relay';
import { Passkeys, type Sender } from '../passkey/service';
import { ORIGIN, type World } from './world';

const SELF = 'extension-id';
export const HOST = new URL(ORIGIN).hostname;
export const sender: Sender = { id: SELF, tab: { id: 7 }, frameId: 0, origin: ORIGIN };

/** What the browser's own functions were called with, and what they answer. */
export class Browser {
  readonly calls: { kind: 'create' | 'get'; options: unknown; self: unknown }[] = [];
  readonly answer = { type: 'public-key', id: 'browser' };
  /** The calls that a test has looked at. */
  seen = 0;
  platform = false;
}

/** A window of its own for each page: the scripts change its prototypes. */
export class Page extends EventTarget {
  readonly CustomEvent = CustomEvent;
  readonly DOMException = DOMException;
  readonly browser = new Browser();
  readonly navigator: { userActivation: { isActive: boolean }; credentials: CredentialsContainer };
  /** `forbidden` by the page's Permissions Policy; a browser without `featurePolicy` does not tell. */
  readonly document: { focus: boolean; forbidden: string; hasFocus(): boolean; featurePolicy: { allowsFeature(name: string): boolean } | undefined } = {
    focus: true,
    forbidden: '',
    hasFocus: () => this.document.focus,
    featurePolicy: { allowsFeature: (name) => name !== this.document.forbidden },
  };
  readonly CredentialsContainer: { prototype: object; new (): object };
  readonly PublicKeyCredential: typeof PublicKeyCredential;
  readonly AuthenticatorAttestationResponse = function AuthenticatorAttestationResponse() {
    throw new TypeError('Illegal constructor');
  };
  readonly AuthenticatorAssertionResponse = function AuthenticatorAssertionResponse() {
    throw new TypeError('Illegal constructor');
  };

  constructor() {
    super();
    const browser = this.browser;
    this.CredentialsContainer = class {
      create(options: unknown) {
        browser.calls.push({ kind: 'create', options, self: this });
        return Promise.resolve(browser.answer);
      }

      get(options: unknown) {
        browser.calls.push({ kind: 'get', options, self: this });
        return Promise.resolve(browser.answer);
      }
    };
    this.PublicKeyCredential = Object.assign(
      function PublicKeyCredential() {
        throw new TypeError('Illegal constructor');
      },
      {
        isUserVerifyingPlatformAuthenticatorAvailable: () => Promise.resolve(browser.platform),
        getClientCapabilities: () => Promise.resolve({ conditionalGet: true, userVerifyingPlatformAuthenticator: browser.platform }),
      },
    ) as unknown as typeof PublicKeyCredential;
    this.navigator = { userActivation: { isActive: true }, credentials: new this.CredentialsContainer() as CredentialsContainer };
  }

  get window(): Window & typeof globalThis {
    return this as unknown as Window & typeof globalThis;
  }

  get credentials(): CredentialsContainer {
    return this.navigator.credentials;
  }

  /** Events of one name as the page sees them. */
  heard(name: string): Record<string, unknown>[] {
    const all: Record<string, unknown>[] = [];
    this.addEventListener(name, (e) => all.push(JSON.parse((e as CustomEvent<string>).detail) as Record<string, unknown>));
    return all;
  }
}

/** The two ends of a port: messages arrive later and as copies; an end that closes tells only the other. */
export class Wire {
  private readonly messages: [((m: unknown) => void)[], ((m: unknown) => void)[]] = [[], []];
  private readonly ends: [(() => void)[], (() => void)[]] = [[], []];
  closed = false;

  end(side: 0 | 1, from?: Sender): RelayPort & { name: string; sender?: Sender } {
    const other = side === 0 ? 1 : 0;
    return {
      name: PORT,
      ...(from === undefined ? {} : { sender: from }),
      postMessage: (m) => {
        const copy = structuredClone(m);
        queueMicrotask(() => {
          for (const l of this.closed ? [] : this.messages[other]) {
            l(copy);
          }
        });
      },
      onMessage: { addListener: (l) => this.messages[side].push(l) },
      onDisconnect: { addListener: (l) => this.ends[side].push(l) },
      disconnect: () => {
        this.close(side);
      },
    };
  }

  /** One side ends the port; without one the browser does, and both hear it. */
  close(side?: 0 | 1): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    queueMicrotask(() => {
      for (const l of [...(side === 0 ? [] : this.ends[0]), ...(side === 1 ? [] : this.ends[1])]) {
        l();
      }
    });
  }
}

/** Opens a page on the host of the world, with the scripts that the browser would run there. */
export function open(w: World, from: Sender = sender): Page & { wires: Wire[]; runtime: Runtime } {
  const passkeys = new Passkeys(w.deps(), SELF);
  const wires: Wire[] = [];
  const runtime: Runtime = {
    connect: () => {
      const wire = new Wire();
      wires.push(wire);
      const port = wire.end(0);
      passkeys.connect(wire.end(1, from));
      return port;
    },
    capable: () => passkeys.capable(from),
  };
  const page = Object.assign(new Page(), { wires, runtime });
  relay(page.window, runtime);
  install(page.window);
  return page;
}

/** Fake time for the limits; everything else goes on as it is. */
export function fakeTime(): void {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
}

const real = setTimeout;
const pause = (ms: number) => new Promise((r) => real(r, ms));

/** Waits in real time, also while the tests have a time of their own (the fake app's cryptography takes some). */
export async function until(done: () => boolean): Promise<void> {
  for (const end = Date.now() + 2000; !done(); await pause(1)) {
    if (Date.now() > end) {
      throw new Error('never');
    }
  }
}

/** A moment for what should not happen. */
export const settle = () => pause(20);
