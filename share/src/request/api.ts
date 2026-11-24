/**
 * The submitter page's requests (spec/18 §8, §10.6): OpenRequestLink, SubmitRequestLink and, for a link with email,
 * SendRequestLinkCode over the Connect protocol with JSON, without credentials, cookies, cache or referrer, each only
 * after a click. The server's answers are untrusted: the caller checks terms and form (18 §4) before showing
 * anything.
 */
import { fromBase64, post, withCode, type Fetch } from '../api';

export const openPath = '/symbolon.v1.RequestLinkService/OpenRequestLink';
export const submitPath = '/symbolon.v1.RequestLinkService/SubmitRequestLink';
export const codePath = '/symbolon.v1.RequestLinkService/SendRequestLinkCode';

/** openRequest asks the server for terms and sealed form of a request, with the access secret A (and the code). */
export async function openRequest(fetchFn: Fetch, origin: string, id: Uint8Array, access: Uint8Array, code = ''):
Promise<{ terms: Uint8Array<ArrayBuffer>; blob: Uint8Array<ArrayBuffer> }> {
  const { terms, blob } = await post(fetchFn, origin + openPath, withCode({ id, access }, code)) as
    { terms?: unknown; blob?: unknown };
  return { terms: fromBase64(terms), blob: fromBase64(blob) };
}

/** submitRequest sends one submission (enc, ct) with the access secret A (and the code of a link with email). */
export async function submitRequest(fetchFn: Fetch, origin: string, id: Uint8Array, access: Uint8Array,
  enc: Uint8Array, ct: Uint8Array, code = ''): Promise<void> {
  await post(fetchFn, origin + submitPath, withCode({ id, access, enc, ct }, code));
}

/** sendRequestCode asks the server to mail a code to the address the requester sealed (spec/18 MC-5). */
export async function sendRequestCode(fetchFn: Fetch, origin: string, id: Uint8Array, access: Uint8Array,
  mailKey: Uint8Array): Promise<void> {
  await post(fetchFn, origin + codePath, { id, access, mailKey });
}
