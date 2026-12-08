/**
 * The content script, injected by the background into frame 0 of the active tab after the user opened the popup
 * (activeTab, spec/14 BX-20, BX-29). It listens only to the background (sender: this extension, no tab) and to
 * submits; nothing of the page can call it. Wiring only: the logic is in handler.ts and forms.ts.
 */
import type { ContentRequest } from '../background/api';
import { answer, watchSubmits, windowOrigin } from './handler';
import { liveLayout } from './forms';

interface Ext {
  runtime: {
    id: string;
    onMessage: { addListener(l: (m: unknown, sender: { id?: string; tab?: unknown }, reply: (r: unknown) => void) => void): void };
    sendMessage(m: unknown): Promise<unknown>;
  };
}

// Firefox offers promises under `browser`, Chromium under `chrome`.
const g = globalThis as unknown as { browser?: Ext; chrome: Ext };
const ext = g.browser ?? g.chrome;

const flag = '__symbolonContent';
const scope = globalThis as unknown as Record<string, boolean>;
if (window === window.top && scope[flag] !== true) {
  scope[flag] = true;
  const layout = liveLayout(window);
  ext.runtime.onMessage.addListener((m, sender, reply) => {
    if (sender.id !== ext.runtime.id || sender.tab !== undefined) {
      return;
    }
    // self.origin, not location.origin alone: a sandboxed document is opaque although its URL names the site (BX-21).
    reply(answer(document, layout, windowOrigin(window), m as ContentRequest));
  });
  watchSubmits(document, layout, () => windowOrigin(window), (values) => {
    void ext.runtime.sendMessage({ kind: 'captured', ...values }).catch(() => undefined);
  });
}
