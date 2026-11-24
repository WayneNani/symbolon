import { describe, expect, it } from 'vitest';
import { hpkeOpen } from '../test/hpke-open';
import { checkPublicKey, seal } from './hpke';

const subtle = globalThis.crypto.subtle;
const sk = new Uint8Array(32).fill(0x11);

async function publicOf(scalar: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const pkcs8 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04,
    0x20, ...scalar]);
  const priv = await subtle.importKey('pkcs8', pkcs8, { name: 'X25519' }, false, ['deriveBits']);
  const base = await subtle.importKey('raw', new Uint8Array([9, ...new Uint8Array(31)]), { name: 'X25519' }, true, []);
  return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: base }, priv, 256));
}

describe('hpke suite 1', () => {
  it('seals to a key that the recipient side opens, with a fresh ephemeral key each time', async () => {
    const pk = await publicOf(sk);
    const info = new Uint8Array([1, 2]);
    const aad = new Uint8Array([3]);
    const pt = new TextEncoder().encode('geheim');
    const a = await seal(subtle, pk, info, aad, pt);
    const b = await seal(subtle, pk, info, aad, pt);
    expect(a.enc.length).toBe(32);
    expect(a.ct.length).toBe(pt.length + 16);
    expect(a.enc).not.toEqual(b.enc);
    expect(new TextDecoder().decode(await hpkeOpen(sk, a.enc, info, aad, a.ct))).toBe('geheim');
    await expect(hpkeOpen(sk, a.enc, info, new Uint8Array([4]), a.ct)).rejects.toThrow();
  });

  it('refuses a small-order key', async () => {
    await expect(checkPublicKey(subtle, new Uint8Array(32))).rejects.toMatchObject({ failure: 'form' });
    await expect(seal(subtle, new Uint8Array(32), new Uint8Array(), new Uint8Array(), new Uint8Array()))
      .rejects.toMatchObject({ failure: 'form' });
    await expect(checkPublicKey(subtle, await publicOf(sk))).resolves.toBeUndefined();
  });
});
