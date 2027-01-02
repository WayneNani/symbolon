/**
 * What the page script, the relay and the background say to each other about a page's passkey request (spec/14 BX-44,
 * BX-45). The page script runs in the page's own world: the page can forge everything it sends. So the relay and the
 * background take from it only what a page may ask for itself, and never the origin.
 */
import type { PasskeyKind } from '../protocol/inner';

/** The events between page script and relay; `detail` is JSON text, which both browsers hand across the worlds. */
export const ASK = 'symbolon-passkey-ask';
export const ANSWER = 'symbolon-passkey-answer';

/** The name of the port that the relay opens for each request and that ends with its page (BX-44). */
export const PORT = 'passkey';

/** A request for the background. */
export interface PageRequest {
  kind: PasskeyKind;
  /** The options in the JSON form of WebAuthn. */
  request: string;
  /** How long the page waits, in milliseconds. */
  timeout: number;
  /** Whether a locked app may ask for the unlock: not if the page can only mean a security key. */
  wake: boolean;
}

/**
 * How a request ended: "native" hands it to the browser's own function, "cancelled" is a NotAllowedError, "exists" an
 * InvalidStateError. `response` is set for "done".
 */
export interface Outcome {
  outcome: 'done' | 'native' | 'cancelled' | 'exists';
  response: string;
}

/** Page script to relay. Only "start" has the fields of a PageRequest. */
export type Ask = { id: number } & (({ op: 'start' } & PageRequest) | { op: 'abort' } | { op: 'capable' });

/** Relay to page script: at once that it takes the question (`taken`), later the outcome or the answer to "capable". */
export type Answer = { id: number } & ({ taken: true } | Outcome | { capable: boolean });

/** The most a request to the app may have, in bytes of its JSON (BX-18). */
export const MAX_REQUEST = 16_384;

const MIN_WAIT = 10_000;
/** How long a page may wait at most; the app has the same limit (BX-46). */
export const MAX_WAIT = 120_000;

/** The time a page waits, within the limits; a page that names none gets the longest. */
export function waitOf(timeout: unknown): number {
  return typeof timeout === 'number' && timeout > 0 ? Math.min(Math.max(timeout, MIN_WAIT), MAX_WAIT) : MAX_WAIT;
}

/** Reads a request that came from the page's world; null if it is none. */
export function pageRequest(v: unknown): PageRequest | null {
  if (typeof v !== 'object' || v === null) {
    return null;
  }
  const { kind, request, timeout, wake } = v as Record<string, unknown>;
  if ((kind !== 'create' && kind !== 'get') || typeof request !== 'string') {
    return null;
  }
  return { kind, request, timeout: waitOf(timeout), wake: wake === true };
}

/** What a request that nobody answered means: a sign-in may go on in the browser, a passkey may have been saved (BX-44). */
export function lost(kind: PasskeyKind): Outcome {
  return { outcome: kind === 'get' ? 'native' : 'cancelled', response: '' };
}
