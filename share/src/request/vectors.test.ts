/**
 * Cross-check of the submitter page against the Go implementation: spec/test-vectors/request-link.json is generated
 * by internal/testvectors from core/requestlink and Go's crypto/hpke. The page must reproduce every intermediate
 * value of the valid vectors, seal the payload bit for bit like Go with the vector's ephemeral key, and reject every
 * negative vector with the same error class.
 */
import { describe, expect, it } from 'vitest';
import requestLink from '../../../spec/test-vectors/request-link.json';
import type { Fetch } from '../api';
import { caeadGcmOpen } from '../crypto';
import { fromHex, toHex } from '../test/helpers';
import { hpkeOpen } from '../test/hpke-open';
import { deriveKeys, passwordKey, verifier } from './keys';
import { parseFragment } from './link';
import { open, sealValues, type Deps } from './page';
import { encodePayload } from './payload';

const subtle = globalThis.crypto.subtle;

interface Vector {
  name: string;
  input: Record<string, string>;
  output?: Record<string, string>;
  valid: boolean;
  error?: string;
}

const vectors = requestLink.vectors as Vector[];

/** server answers OpenRequestLink with the vector's terms and blob. */
function deps(v: Vector): Deps {
  const b64 = (hex: string) => btoa(String.fromCharCode(...fromHex(hex)));
  const fetchFn: Fetch = () => Promise.resolve(new Response(JSON.stringify({ terms: b64(v.input['terms'] ?? ''),
    blob: b64(v.input['blob'] ?? '') })));
  return { hash: '', clearHash: () => undefined, origin: '', subtle, fetch: fetchFn };
}

/** run is the page's pipeline on a vector: parse, derive, open and check, and with values seal. */
async function run(v: Vector): Promise<void> {
  const link = parseFragment(v.input['fragment'] ?? '');
  const opened = await open(deps(v), link, await deriveKeys(subtle, link, v.input['password'] ?? ''), '');
  const values = JSON.parse(v.input['values'] ?? 'null') as string[] | null;
  if (values !== null) {
    await sealValues(subtle, link, opened, values);
  }
}

describe('request-link.json', () => {
  it('has positive and negative vectors', () => {
    expect(vectors.filter((v) => v.valid).length).toBe(3);
    expect(vectors.filter((v) => !v.valid).length).toBeGreaterThan(15);
  });

  it.each(vectors.filter((v) => v.valid).map((v) => [v.name, v] as const))('%s', async (_, v) => {
    const out = v.output!;
    const link = parseFragment(v.input['fragment']!);
    expect(toHex(link.id)).toBe(out['id']);
    expect(toHex(link.key)).toBe(out['link_key']);
    expect(toHex(link.pin)).toBe(out['pin']);
    const keys = await deriveKeys(subtle, link, v.input['password']!);
    expect(toHex(keys.form)).toBe(out['key']);
    expect(toHex(keys.access)).toBe(out['access']);
    expect(toHex(await verifier(subtle, keys.access))).toBe(out['verifier']);
    if (link.password) {
      expect(toHex(await passwordKey(subtle, v.input['password']!, link.id))).toBe(out['password_key']);
    }
    if (out['mail_key'] !== undefined) {
      expect(link.email).toBe(true);
      expect(toHex(keys.mail)).toBe(out['mail_key']);
    }
    const form = await caeadGcmOpen(subtle, keys.form, 'request-meta', fromHex(v.input['terms']!), fromHex(v.input['blob']!));
    expect(toHex(form)).toBe(out['form']);
    const opened = await open(deps(v), link, keys, '');
    expect(opened.form.purpose).toBe(out['purpose']);
    expect(opened.form.fields).toEqual(JSON.parse(out['fields']!));
    expect(toHex(opened.form.pk)).toBe(out['pk']);
    const values = JSON.parse(v.input['values']!) as string[];
    expect(toHex(encodePayload(values, opened.form.fields.length))).toBe(out['payload']);
    // Sealed with the vector's ephemeral key, the page produces Go's enc and ciphertext exactly.
    const { enc, ct } = await sealValues(subtle, link, opened, values, fromHex(v.input['eph']!));
    expect(toHex(enc)).toBe(out['enc']);
    expect(toHex(ct)).toBe(out['ct']);
    // And a fresh ephemeral key opens with the requester's key (second implementation in src/test).
    const fresh = await sealValues(subtle, link, opened, values);
    expect(toHex(fresh.enc)).not.toBe(out['enc']);
    const info = new Uint8Array([...new TextEncoder().encode('symbolon/v1/request'), ...link.id]);
    expect(toHex(await hpkeOpen(fromHex(out['sk']!), fresh.enc, info, link.pin, fresh.ct))).toBe(out['payload']);
  });

  it.each(vectors.filter((v) => !v.valid).map((v) => [v.name, v] as const))('%s', async (_, v) => {
    await expect(run(v)).rejects.toMatchObject({ failure: v.error });
  });
});
