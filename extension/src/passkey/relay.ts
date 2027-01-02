/**
 * The relay (spec/14 BX-44, BX-45): the content script in the browser's isolated world beside the page script. It passes on one
 * request at a time, only after an action of the user in the page, over a port that ends with the page. What it gets from the page's
 * world is foreign.
 */
import type { PasskeyKind } from '../protocol/inner';
import { ANSWER, ASK, lost, pageRequest, type Answer, type Outcome } from './messages';

export interface RelayPort {
  postMessage(m: unknown): void;
  onMessage: { addListener(l: (m: unknown) => void): void };
  onDisconnect: { addListener(l: () => void): void };
  disconnect(): void;
}

export interface Runtime {
  /** Opens the port for one request; throws when the extension is gone (updated or removed). */
  connect(): RelayPort;
  /** Asks the background whether this page has a platform authenticator in Symbolon (BX-48). */
  capable(): Promise<unknown>;
}

/** Chromium's way to ask for the Permissions Policy of a page; Firefox has none. */
type Policy = Document & { featurePolicy?: { allowsFeature(name: string): boolean } };

export function relay(w: Window & typeof globalThis, runtime: Runtime): void {
  let open: { id: number; port: RelayPort } | null = null;
  const tell = (a: Answer) => {
    w.dispatchEvent(new w.CustomEvent(ANSWER, { detail: JSON.stringify(a) }));
  };
  /** Ends the request; the closed port ends it in the background and in the app too. */
  const end = (o: Outcome | null) => {
    if (open === null) {
      return;
    }
    const { id, port } = open;
    open = null;
    port.disconnect();
    if (o !== null) {
      tell({ id, ...o });
    }
  };
  /** Whether the browser's own function could ask the user now: if not, its error is the answer. */
  const may = (kind: PasskeyKind) =>
    w.navigator.userActivation.isActive &&
    w.document.hasFocus() &&
    (w.document as Policy).featurePolicy?.allowsFeature(`publickey-credentials-${kind}`) !== false;
  const start = (id: number, m: unknown) => {
    const request = pageRequest(m);
    if (request === null || open !== null || !may(request.kind)) {
      return;
    }
    const port = runtime.connect();
    const mine = { id, port };
    open = mine;
    port.onMessage.addListener((o) => {
      if (open === mine) {
        end(o as Outcome);
      }
    });
    port.onDisconnect.addListener(() => {
      if (open === mine) {
        end(lost(request.kind));
      }
    });
    tell({ id, taken: true });
    port.postMessage(request);
  };

  w.addEventListener(ASK, (event) => {
    let m: Record<string, unknown>;
    try {
      m = JSON.parse((event as CustomEvent<string>).detail) as Record<string, unknown>;
      const id = m['id'];
      if (typeof id !== 'number') {
        return;
      }
      switch (m['op']) {
        case 'start':
          start(id, m);
          break;
        case 'abort':
          if (open?.id === id) {
            end(null);
          }
          break;
        case 'capable': {
          const capable = runtime.capable(); // before "taken": it throws when the extension is gone
          tell({ id, taken: true });
          capable.then(
            (v) => {
              tell({ id, capable: v === true });
            },
            () => {
              tell({ id, capable: false });
            },
          );
        }
      }
    } catch {
      // Not from the page script, or the extension is gone: without "taken" the page script goes on with the browser.
    }
  });
  // A page that goes into the browser's cache would otherwise hear of the closed port when it comes back.
  w.addEventListener('pagehide', () => {
    end({ outcome: 'cancelled', response: '' });
  });
}
