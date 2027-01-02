/**
 * The part of the WebExtension API the background uses, as an interface: background/main.ts binds it to `chrome` /
 * `browser`, the tests to fakes. Nothing here reaches the network; the only way out is the native-messaging port.
 */
import type { Pairing } from '../protocol/pairing';

export interface Port {
  postMessage(message: unknown): void;
  onMessage: { addListener(listener: (message: unknown) => void): void };
  onDisconnect: { addListener(listener: () => void): void };
  disconnect(): void;
}

export interface Tab {
  id: number;
  url: string | undefined;
}

export interface Api {
  connectNative(): Port;
  /** The active tab of the current window (activeTab grants its URL after the user's gesture). */
  activeTab(): Promise<Tab | null>;
  /** Injects the content script into frame 0 of the tab (idempotent). */
  inject(tabId: number): Promise<void>;
  /** Sends a message to the content script in frame 0 of the tab. */
  toTab(tabId: number, message: ContentRequest): Promise<unknown>;
  setBadge(tabId: number, text: string): Promise<void>;
  /** Whether the user switched passkeys on for this host (BX-43). */
  granted(host: string): Promise<boolean>;
  /** Session storage: memory only, never on disk (BX-27). */
  sessionGet(key: string): Promise<unknown>;
  sessionSet(key: string, value: unknown): Promise<void>;
  sessionRemove(key: string): Promise<void>;
}

/** Where the pairing is kept (IndexedDB, the key non-extractable), and beside it the one bit of BX-48 (BX-40). */
export interface PairingStore {
  load(): Promise<Pairing | null>;
  save(p: Pairing): Promise<void>;
  /** Forgets both. */
  clear(): Promise<void>;
  /** Whether the app could verify the user when it last said so; false without an answer. */
  verifies(): Promise<boolean>;
  saveVerifies(v: boolean): Promise<void>;
}

/** Messages of the background to the content script. */
export type ContentRequest =
  | { kind: 'detect' }
  | { kind: 'fill'; origin: string; username: string; password: string; allowTarget: string | null }
  | { kind: 'fill-code'; origin: string; code: string; allowTarget: string | null }
  | { kind: 'read'; origin: string };

/** What the content script reports about the page (no values). */
export interface FormInfo {
  password: boolean;
  username: boolean;
  otp: boolean;
  /** Where the login form sends to (BX-22). */
  target: string | null;
  blocked: boolean;
  /** Where the form of the field for a one-time code sends to. */
  code: { target: string | null; blocked: boolean };
}
