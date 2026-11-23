/**
 * The page's only request (spec/08 §6 step 3): OpenShareLink over the Connect protocol with JSON, without
 * credentials, cookies, cache or referrer. The server's answer is untrusted: the caller checks meta and ciphertext
 * (SL-8) before showing anything.
 */

/** The outcomes of a fetch that the page explains to the recipient. */
export type FetchFailure = 'gone' | 'denied' | 'limited' | 'server' | 'network';

export class FetchError extends Error {
  constructor(readonly failure: FetchFailure) {
    super(`share link fetch: ${failure}`);
    this.name = 'FetchError';
  }
}

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

export const openPath = '/symbolon.v1.ShareLinkService/OpenShareLink';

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

/** openShare asks the server for meta and ciphertext of a share, with the access secret A. */
export async function openShare(fetchFn: Fetch, origin: string, id: Uint8Array, access: Uint8Array):
Promise<{ meta: Uint8Array<ArrayBuffer>; blob: Uint8Array<ArrayBuffer> }> {
  let res: Response;
  try {
    res = await fetchFn(origin + openPath, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Connect-Protocol-Version': '1' },
      body: JSON.stringify({ id: toBase64(id), access: toBase64(access) }),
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
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    throw new FetchError('server');
  }
  if (typeof body !== 'object' || body === null) {
    throw new FetchError('server');
  }
  const { meta, blob } = body as { meta?: unknown; blob?: unknown };
  return { meta: fromBase64(meta), blob: fromBase64(blob) };
}
