/**
 * The submitter page's two requests (spec/18 §8): OpenRequestLink and SubmitRequestLink over the Connect protocol
 * with JSON, without credentials, cookies, cache or referrer, each only after a click. The server's answers are
 * untrusted: the caller checks terms and form (18 §4) before showing anything.
 */
import { FetchError, type Fetch, type FetchFailure } from '../api';

export const openPath = '/symbolon.v1.RequestLinkService/OpenRequestLink';
export const submitPath = '/symbolon.v1.RequestLinkService/SubmitRequestLink';

function toBase64(b: Uint8Array): string {
  return btoa(String.fromCharCode(...b));
}

function fromBase64(v: unknown): Uint8Array<ArrayBuffer> {
  if (typeof v !== 'string') {
    throw new FetchError('server');
  }
  try {
    return Uint8Array.from(atob(v), (c) => c.charCodeAt(0));
  } catch {
    throw new FetchError('server');
  }
}

const failures: Record<number, FetchFailure> = { 403: 'denied', 404: 'gone', 429: 'limited' };

async function post(fetchFn: Fetch, url: string, body: Record<string, Uint8Array>): Promise<unknown> {
  const json: Record<string, string> = {};
  for (const [k, v] of Object.entries(body)) {
    json[k] = toBase64(v);
  }
  let res: Response;
  try {
    res = await fetchFn(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Connect-Protocol-Version': '1' },
      body: JSON.stringify(json),
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
    });
  } catch {
    throw new FetchError('network');
  }
  if (!res.ok) {
    throw new FetchError(failures[res.status] ?? 'server');
  }
  let parsed: unknown;
  try {
    parsed = await res.json();
  } catch {
    throw new FetchError('server');
  }
  if (typeof parsed !== 'object' || parsed === null) {
    throw new FetchError('server');
  }
  return parsed;
}

/** openRequest asks the server for terms and sealed form of a request, with the access secret A. */
export async function openRequest(fetchFn: Fetch, origin: string, id: Uint8Array, access: Uint8Array):
Promise<{ terms: Uint8Array<ArrayBuffer>; blob: Uint8Array<ArrayBuffer> }> {
  const { terms, blob } = await post(fetchFn, origin + openPath, { id, access }) as { terms?: unknown; blob?: unknown };
  return { terms: fromBase64(terms), blob: fromBase64(blob) };
}

/** submitRequest sends one submission (enc, ct) with the access secret A. */
export async function submitRequest(fetchFn: Fetch, origin: string, id: Uint8Array, access: Uint8Array,
  enc: Uint8Array, ct: Uint8Array): Promise<void> {
  await post(fetchFn, origin + submitPath, { id, access, enc, ct });
}
