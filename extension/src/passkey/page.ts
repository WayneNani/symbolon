/**
 * The page script (spec/14 BX-43, BX-44): in the page's own world, before the page's scripts, in the top frame of hosts that the
 * user switched on. It puts itself before navigator.credentials and hands every request that Symbolon does not answer
 * unchanged to the browser's own function. It knows nothing that the page may not know.
 */
import type { PasskeyKind } from '../protocol/inner';
import { creationJSON, credential, requestJSON, securityKeyOnly } from './json';
import { ANSWER, ASK, waitOf, type Answer, type Ask, type Outcome, type PageRequest } from './messages';

/** How long the browser's dialog waits for the focus to come back from the app. */
export const FOCUS_MS = 30_000;
const FOCUS_STEP = 200;

const installed = Symbol.for('symbolon.passkey');

type Options = CredentialCreationOptions & CredentialRequestOptions;
type Method = (this: CredentialsContainer, options?: Options) => Promise<Credential | null>;
type Without<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;

/** What the app may take of a call; null for what only the browser can answer. */
function requestOf(kind: PasskeyKind, options: Options | undefined): (PageRequest & { signal: AbortSignal | undefined }) | null {
  // A request for passwords or other credentials beside the passkey, or one that waits in a form field.
  const known = ['publicKey', 'signal', 'mediation'];
  if (options?.publicKey === undefined || !Object.keys(options).every((k) => known.includes(k))) {
    return null;
  }
  if (!['optional', 'required'].includes(options.mediation ?? 'optional') || options.signal?.aborted === true) {
    return null;
  }
  const { timeout, hints } = options.publicKey as { timeout?: number; hints?: unknown };
  const get = options.publicKey as PublicKeyCredentialRequestOptions;
  return {
    kind,
    request: kind === 'get' ? requestJSON(get, hints) : creationJSON(options.publicKey, hints),
    timeout: waitOf(timeout),
    wake: kind === 'create' || !securityKeyOnly(get.allowCredentials),
    signal: options.signal,
  };
}

export function install(w: Window & typeof globalThis): void {
  const container = w.CredentialsContainer.prototype as CredentialsContainer & { [installed]?: true };
  if (container[installed] === true) {
    return;
  }
  Object.defineProperty(container, installed, { value: true });

  let last = 0;
  let busy = false;
  const waiting = new Map<number, (a: Answer) => void>();
  w.addEventListener(ANSWER, (event) => {
    const a = JSON.parse((event as CustomEvent<string>).detail) as Answer;
    waiting.get(a.id)?.(a);
  });
  const tell = (m: Ask) => {
    w.dispatchEvent(new w.CustomEvent(ASK, { detail: JSON.stringify(m) }));
  };
  /** Asks the relay, which says at once whether it takes the question: null if not, or if there is none. */
  const ask = <T extends Answer>(m: Without<Ask, 'id'>): { id: number; answer: Promise<T> } | null => {
    const id = ++last;
    const state = { taken: false };
    const answer = new Promise<T>((resolve) => {
      waiting.set(id, (a) => {
        if ('taken' in a) {
          state.taken = true;
          return;
        }
        waiting.delete(id);
        resolve(a as T);
      });
    });
    tell({ id, ...m });
    if (!state.taken) {
      waiting.delete(id);
      return null;
    }
    return { id, answer };
  };

  const focused = async () => {
    for (let waited = 0; !w.document.hasFocus(); waited += FOCUS_STEP) {
      if (waited >= FOCUS_MS) {
        return false;
      }
      await new Promise((resolve) => setTimeout(resolve, FOCUS_STEP));
    }
    return true;
  };
  const refused = () => new w.DOMException('The operation either timed out or was not allowed.', 'NotAllowedError');

  const finish = async (kind: PasskeyKind, o: Outcome, signal: AbortSignal | undefined, native: () => Promise<Credential | null>) => {
    switch (o.outcome) {
      case 'done':
        return credential(w, kind, o.response);
      case 'exists':
        throw new w.DOMException('The authenticator already has a credential of this account.', 'InvalidStateError');
      case 'native':
        // The browser opens its dialog only for a page with the focus, which the app may have had.
        if ((await focused()) && signal?.aborted !== true) {
          return native();
        }
    }
    throw refused();
  };

  const wrap = (kind: PasskeyKind, browser: Method): Method =>
    function (this: CredentialsContainer, ...args) {
      const native = () => Reflect.apply(browser, this, args);
      let request: ReturnType<typeof requestOf> = null;
      try {
        request = busy ? null : requestOf(kind, args[0]);
      } catch {
        // No valid options: the browser says what is wrong with them.
      }
      if (request === null) {
        return native();
      }
      const { signal, ...rest } = request;
      const asked = ask<{ id: number } & Outcome>({ op: 'start', ...rest });
      if (asked === null) {
        return native();
      }
      busy = true;
      return new Promise<Credential | null>((resolve, reject) => {
        signal?.addEventListener('abort', () => {
          tell({ id: asked.id, op: 'abort' });
          reject(signal.reason as Error);
        });
        asked.answer.then((o) => finish(kind, o, signal, native)).then(resolve, reject);
      }).finally(() => {
        busy = false;
      });
    };
  const replace = (target: object, name: string, value: unknown) => {
    Object.defineProperty(target, name, { value, writable: true, enumerable: true, configurable: true });
  };
  // The browser's own functions, called with the caller's `this`.
  const { create, get } = container as unknown as { create: Method; get: Method };
  replace(container, 'create', wrap('create', create));
  replace(container, 'get', wrap('get', get));

  /** Whether Symbolon can verify the user here (BX-48); false without the relay or a pairing. */
  const capable = async () => {
    const asked = ask<{ id: number; capable: boolean }>({ op: 'capable' });
    return asked !== null && (await asked.answer).capable;
  };
  const credentials = w.PublicKeyCredential;
  const available = credentials.isUserVerifyingPlatformAuthenticatorAvailable.bind(credentials);
  replace(credentials, 'isUserVerifyingPlatformAuthenticatorAvailable', async () => (await available()) || (await capable()));
  const capabilities = credentials.getClientCapabilities.bind(credentials);
  replace(credentials, 'getClientCapabilities', async () => {
    const own = await capabilities();
    return (await capable()) ? { ...own, userVerifyingPlatformAuthenticator: true, passkeyPlatformAuthenticator: true } : own;
  });
}
