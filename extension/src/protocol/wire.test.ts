import { describe, expect, it } from 'vitest';
import { b64, concat, equalBytes, len16, u64be, unb64 } from './bytes';
import { AnswerError, candidates, empty, login, parseAnswer, passkeyBegin, passkeyFinish, totp, updated } from './inner';
import { decodeFromApp, ProtocolError } from './wire';

const k32 = b64(new Uint8Array(32).fill(1));
const k16 = b64(new Uint8Array(16).fill(2));

describe('bytes', () => {
  it('encodes and decodes base64url canonically', () => {
    for (let n = 0; n < 8; n++) {
      const v = new Uint8Array(n).map((_, i) => i * 37 + 250);
      expect(unb64(b64(v))).toEqual(v);
    }
    expect(b64(new Uint8Array([0xfb, 0xff]))).toBe('-_8');
    expect(unb64('a')).toBeNull();
    expect(unb64('ab=c')).toBeNull();
    expect(unb64('AR')).toBeNull();
    expect(unb64('AQ')).toEqual(new Uint8Array([1]));
    expect(len16(new Uint8Array([7]))).toEqual(new Uint8Array([0, 1, 7]));
    expect(u64be(258)).toEqual(new Uint8Array([0, 0, 0, 0, 0, 0, 1, 2]));
    expect(concat()).toEqual(new Uint8Array(0));
    expect(equalBytes(new Uint8Array([1]), new Uint8Array([1, 2]))).toBe(false);
  });
});

describe('decodeFromApp', () => {
  it('accepts every type of the app', () => {
    expect(decodeFromApp({ t: 'pair-keys', pk: k32, nonce: k32 }).t).toBe('pair-keys');
    expect(decodeFromApp({ t: 'pair-done', id: k16, mac: k32 }).t).toBe('pair-done');
    expect(decodeFromApp({ t: 'hello-ok', nonce: k32 }).t).toBe('hello-ok');
    expect(decodeFromApp({ t: 'awake' })).toEqual({ t: 'awake' });
    expect(decodeFromApp({ t: 'res', c: 3, box: b64(new Uint8Array(61)) })).toMatchObject({ t: 'res', c: 3 });
    expect(decodeFromApp({ t: 'error', code: 'no-app' })).toEqual({ t: 'error', code: 'no-app' });
  });

  it.each([
    ['null', null],
    ['array', []],
    ['string', 'x'],
    ['unknown type', { t: 'x' }],
    ['extension type', { t: 'hello', v: 1, id: k16, nonce: k32 }],
    ['missing key', { t: 'hello-ok' }],
    ['extra key', { t: 'hello-ok', nonce: k32, x: 1 }],
    ['extra key without others', { t: 'awake', v: 1 }],
    ['short key', { t: 'pair-keys', pk: k16, nonce: k32 }],
    ['bytes as number', { t: 'hello-ok', nonce: 1 }],
    ['padding', { t: 'hello-ok', nonce: `${k32}=` }],
    ['counter zero', { t: 'res', c: 0, box: b64(new Uint8Array(61)) }],
    ['counter fraction', { t: 'res', c: 1.5, box: b64(new Uint8Array(61)) }],
    ['counter string', { t: 'res', c: '1', box: b64(new Uint8Array(61)) }],
    ['counter too large', { t: 'res', c: 2 ** 53, box: b64(new Uint8Array(61)) }],
    ['short box', { t: 'res', c: 1, box: b64(new Uint8Array(60)) }],
    ['unknown error', { t: 'error', code: 'oops' }],
    ['error code number', { t: 'error', code: 1 }],
  ])('refuses %s', (_, v) => {
    expect(() => decodeFromApp(v)).toThrow(ProtocolError);
  });
});

describe('answers', () => {
  it('reads ok objects and error codes', () => {
    expect(() => parseAnswer('{"error":"rate"}')).toThrow(AnswerError);
    for (const bad of ['x', '[]', '{"error":"oops"}', '{"ok":1}', '{"ok":{},"x":1}', '{}']) {
      expect(() => parseAnswer(bad)).toThrow(ProtocolError);
    }
    for (const code of ['locked', 'not-found', 'invalid', 'rate', 'unavailable', 'integrity', 'withheld', 'unknown']) {
      expect(() => parseAnswer(JSON.stringify({ error: code }))).toThrow(expect.objectContaining({ name: 'AnswerError', code }) as Error);
    }
    const bits = { passkey: false, verifies: true };
    expect(() => candidates({ items: 'x', ...bits })).toThrow(ProtocolError);
    expect(() => candidates({ items: [null], ...bits })).toThrow(ProtocolError);
    expect(candidates({ items: new Array(50).fill({ id: 'i', title: 't', username: 'u', totp: true }), ...bits }).items).toHaveLength(50);
    for (const wrong of [{ items: [] }, { items: [], ...bits, passkey: 1 }, { items: [], ...bits, verifies: null }]) {
      expect(() => candidates(wrong)).toThrow(ProtocolError);
    }
    for (const wrong of [{ accepted: true }, { accepted: 'yes', verifies: true }, { accepted: true, verifies: 1 }]) {
      expect(() => passkeyBegin(wrong)).toThrow(ProtocolError);
    }
    for (const wrong of [{ result: 'done' }, { result: 'other', response: '' }, { result: 'done', response: null }]) {
      expect(() => passkeyFinish(wrong)).toThrow(ProtocolError);
    }
    expect(() => candidates({ items: [1], ...bits })).toThrow(ProtocolError);
    expect(() => candidates({ items: [{ id: 'i', title: 't', username: 'u', totp: 'yes' }], ...bits })).toThrow(ProtocolError);
    expect(() => candidates({ items: [{ id: 1, title: 't', username: 'u', totp: true }], ...bits })).toThrow(ProtocolError);
    expect(() => candidates({ items: new Array(51).fill({ id: 'i', title: 't', username: 'u', totp: true }), ...bits })).toThrow(ProtocolError);
    expect(() => login({ username: 'u' })).toThrow(ProtocolError);
    expect(() => totp({ code: '1', validFor: '2' })).toThrow(ProtocolError);
    expect(() => updated({ changed: 1 })).toThrow(ProtocolError);
    expect(() => {
      empty({ x: 1 });
    }).toThrow(ProtocolError);
  });
});

describe('caead', () => {
  it('refuses short boxes and a tag that does not verify', async () => {
    const { caeadOpen, caeadSealNonce, CryptoError } = await import('./crypto');
    const subtle = globalThis.crypto.subtle;
    const key = new Uint8Array(32).fill(3);
    await expect(caeadOpen(subtle, key, 'ext-request', new Uint8Array(0), new Uint8Array(60))).rejects.toBeInstanceOf(CryptoError);
    const sealed = await caeadSealNonce(subtle, key, 'ext-request', new Uint8Array(0), new Uint8Array([1, 2]), new Uint8Array(12));
    expect(sealed[0]).toBe(1);
    expect(sealed.length).toBe(61 + 2);
    await expect(caeadOpen(subtle, key, 'ext-request', new Uint8Array(0), sealed)).resolves.toEqual(new Uint8Array([1, 2]));
    for (const g of [0, 2]) {
      const other = sealed.slice();
      other[0] = g;
      await expect(caeadOpen(subtle, key, 'ext-request', new Uint8Array(0), other)).rejects.toBeInstanceOf(CryptoError);
    }
    sealed[sealed.length - 1]! ^= 1;
    await expect(caeadOpen(subtle, key, 'ext-request', new Uint8Array(0), sealed)).rejects.toBeInstanceOf(CryptoError);
  });
});
