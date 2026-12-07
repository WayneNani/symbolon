/**
 * The background (service worker in Chromium, event page in Firefox). Wiring only: it binds the WebExtension API
 * and IndexedDB to Background (service.ts) and accepts messages only from this extension's popup and from its
 * content script in frame 0 (spec/14 BX-25). There is no external message listener.
 */
import { PortChannel } from './native';
import { Background, type PopupRequest } from './service';
import type { Api, PairingStore } from './api';
import type { Pairing } from '../protocol/pairing';

interface Sender {
  id?: string;
  url?: string;
  tab?: { id?: number };
  frameId?: number;
}

interface Ext {
  runtime: {
    id: string;
    getURL(path: string): string;
    connectNative(name: string): Api extends { connectNative(): infer P } ? P : never;
    onMessage: { addListener(l: (m: unknown, sender: Sender, reply: (r: unknown) => void) => boolean | undefined): void };
  };
  tabs: {
    query(q: { active: boolean; currentWindow: boolean }): Promise<{ id?: number; url?: string }[]>;
    sendMessage(tabId: number, m: unknown, options: { frameId: number }): Promise<unknown>;
  };
  scripting: { executeScript(d: { target: { tabId: number; frameIds: number[] }; files: string[] }): Promise<unknown> };
  action: { setBadgeText(d: { tabId: number; text: string }): Promise<void> };
  storage: {
    session: {
      get(key: string): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(key: string): Promise<void>;
    };
  };
}

const g = globalThis as unknown as { browser?: Ext; chrome: Ext };
const ext = g.browser ?? g.chrome;
const HOST = 'space.symbolon.nm';

const api: Api = {
  connectNative: () => ext.runtime.connectNative(HOST),
  activeTab: async () => {
    const [tab] = await ext.tabs.query({ active: true, currentWindow: true });
    return tab?.id === undefined ? null : { id: tab.id, url: tab.url };
  },
  inject: async (tabId) => {
    await ext.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ['content.js'] });
  },
  toTab: (tabId, m) => ext.tabs.sendMessage(tabId, m, { frameId: 0 }),
  setBadge: (tabId, text) => ext.action.setBadgeText({ tabId, text }),
  sessionGet: async (key) => (await ext.storage.session.get(key))[key],
  sessionSet: (key, value) => ext.storage.session.set({ [key]: value }),
  sessionRemove: (key) => ext.storage.session.remove(key),
};

/** The pairing in IndexedDB: the key as a non-extractable CryptoKey (structured clone keeps it so, BX-40). */
function idb<T>(run: (store: IDBObjectStore) => IDBRequest<T>, mode: IDBTransactionMode): Promise<T> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('symbolon', 1);
    open.onupgradeneeded = () => {
      open.result.createObjectStore('pairing');
    };
    open.onerror = () => {
      reject(open.error ?? new Error('idb'));
    };
    open.onsuccess = () => {
      const req = run(open.result.transaction('pairing', mode).objectStore('pairing'));
      req.onsuccess = () => {
        resolve(req.result);
        open.result.close();
      };
      req.onerror = () => {
        reject(req.error ?? new Error('idb'));
        open.result.close();
      };
    };
  });
}

const store: PairingStore = {
  load: async () => ((await idb((s) => s.get('pairing'), 'readonly')) as Pairing | undefined) ?? null,
  save: async (p) => {
    await idb((s) => s.put(p, 'pairing'), 'readwrite');
  },
  clear: async () => {
    await idb((s) => s.delete('pairing'), 'readwrite');
  },
};

/** The caller as the host reports it (BX-3): the extension origin in Chromium, the add-on id in Firefox. */
const base = ext.runtime.getURL('');
const caller = base.startsWith('chrome-extension://') ? base : ext.runtime.id;

const background = new Background({
  api,
  store,
  subtle: crypto.subtle,
  random: (n) => crypto.getRandomValues(new Uint8Array(n)),
  caller,
  now: Date.now,
  channel: () => new PortChannel(api.connectNative()),
});

const popupURL = ext.runtime.getURL('popup.html');

ext.runtime.onMessage.addListener((m, sender, reply) => {
  if (sender.id !== ext.runtime.id) {
    return undefined;
  }
  const kind = (m as { kind?: unknown } | null)?.kind;
  if (sender.tab === undefined && sender.url === popupURL) {
    void background.popup(m as PopupRequest).then(reply);
    return true;
  }
  if (kind === 'captured' && sender.tab?.id !== undefined) {
    void background.captured(sender.tab.id, sender.frameId ?? -1, sender.url, m);
  }
  return undefined;
});
