/**
 * The page's requests (spec/08 §6 step 3, spec/18 §10.6): OpenShareLink and, for a link with email,
 * SendShareLinkCode over the Connect protocol with JSON, without credentials, cookies, cache or referrer. The
 * server's answer is untrusted: the caller checks meta and ciphertext (SL-8) before showing anything.
 */

/** The outcomes of a fetch that the page explains to the recipient ('code': a missing, wrong or expired code). */
export type FetchFailure = 'gone' | 'denied' | 'limited' | 'code' | 'server' | 'network';

export class FetchError extends Error {
  constructor(readonly failure: FetchFailure) {
    super(`share link fetch: ${failure}`);
    this.name = 'FetchError';
  }
}

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

export const openPath = '/symbolon.v1.ShareLinkService/OpenShareLink';
export const codePath = '/symbolon.v1.ShareLinkService/SendShareLinkCode';

function toBase64(b: Uint8Array): string {
  return btoa(String.fromCharCode(...b));
}

/** fromBase64 decodes a byte field of a response; anything else is a server failure. */
export function fromBase64(v: unknown): Uint8Array<ArrayBuffer> {
  if (typeof v !== 'string') {
    throw new FetchError('server');
  }
  try {
    return Uint8Array.from(atob(v), (c) => c.charCodeAt(0));
  } catch {
    throw new FetchError('server');
  }
}

const failures: Record<number, FetchFailure> = { 401: 'code', 403: 'denied', 404: 'gone', 429: 'limited' };

/** post sends one Connect JSON request: byte fields in base64, text fields as they are; it returns the object. */
export async function post(fetchFn: Fetch, url: string, body: Record<string, Uint8Array | string>): Promise<object> {
  const json: Record<string, string> = {};
  for (const [k, v] of Object.entries(body)) {
    json[k] = typeof v === 'string' ? v : toBase64(v);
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

/** withCode adds the mailed code to a request body of a link with email ("" adds nothing). */
export function withCode(body: Record<string, Uint8Array>, code: string): Record<string, Uint8Array | string> {
  return code === '' ? body : { ...body, code };
}

/** openShare asks the server for meta and ciphertext of a share, with the access secret A (and the mailed code). */
export async function openShare(fetchFn: Fetch, origin: string, id: Uint8Array, access: Uint8Array, code = ''):
Promise<{ meta: Uint8Array<ArrayBuffer>; blob: Uint8Array<ArrayBuffer> }> {
  const { meta, blob } = await post(fetchFn, origin + openPath, withCode({ id, access }, code)) as
    { meta?: unknown; blob?: unknown };
  return { meta: fromBase64(meta), blob: fromBase64(blob) };
}

/** sendShareCode asks the server to mail a code to the address the sender sealed (spec/18 MC-5). */
export async function sendShareCode(fetchFn: Fetch, origin: string, id: Uint8Array, access: Uint8Array,
  mailKey: Uint8Array): Promise<void> {
  await post(fetchFn, origin + codePath, { id, access, mailKey });
}
