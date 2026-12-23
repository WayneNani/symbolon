import { describe, expect, it } from 'vitest';
import { decodeBase64url, maxLifetime, modeOf, parseContent, parseFragment, parseMeta, parseMode, ShareError,
  type Link } from './link';
import { encode, type Enc } from './test/helpers';

function b64url(b: Uint8Array): string {
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fragment(mode: number): string {
  const b = new Uint8Array(49);
  b[0] = mode;
  b.fill(5, 1, 17);
  b.fill(9, 17);
  return b64url(b);
}

describe('parseFragment', () => {
  it('parses both modes', () => {
    const plain = parseFragment(fragment(1));
    expect(plain.password).toBe(false);
    expect(plain.id).toEqual(new Uint8Array(16).fill(5));
    expect(plain.key).toEqual(new Uint8Array(32).fill(9));
    expect(parseFragment(fragment(2)).password).toBe(true);
    expect(plain.email).toBe(false);
  });
  it('parses the email modes (spec/18 MC-1)', () => {
    expect(parseFragment(fragment(3))).toMatchObject({ password: false, email: true });
    expect(parseFragment(fragment(4))).toMatchObject({ password: true, email: true });
    expect(parseFragment(fragment(2))).toMatchObject({ password: true, email: false });
    expect(modeOf({ password: false })).toBe(1);
    expect(modeOf({ password: true, email: true })).toBe(4);
    expect(parseMode(undefined)).toBeNull();
  });
  const good = fragment(1);
  it.each([
    ['empty', ''],
    ['short', good.slice(1)],
    ['long', good + 'A'],
    ['invalid character', '!' + good.slice(1)],
    ['standard alphabet', '+' + good.slice(1)],
    ['padding', good.slice(0, -1) + '='],
    ['trailing bits', good.slice(0, -1) + 'B'],
    ['mode 0', fragment(0)],
    ['mode 5', fragment(5)],
  ])('rejects %s', (_, s) => {
    expect(() => parseFragment(s)).toThrow(ShareError);
  });
  it('decodes base64url strictly', () => {
    expect(decodeBase64url('AQI')).toEqual(new Uint8Array([1, 2]));
    expect(() => decodeBase64url('A')).toThrow(ShareError);
    expect(() => decodeBase64url('AQJ')).toThrow(ShareError);
  });
});

const link: Link = { id: new Uint8Array(16).fill(5), key: new Uint8Array(32), password: false };
const meta = (patch: Record<string, Enc> = {}, drop?: string): Uint8Array => {
  const m: Record<string, Enc> = { v: 1, id: link.id, password: false, created: 100, expires: 200, max_views: 1, ...patch };
  return encode(Object.fromEntries(Object.entries(m).filter(([k]) => k !== drop)));
};

describe('parseMeta', () => {
  it('accepts a matching meta and its limits', () => {
    expect(parseMeta(meta(), link)).toEqual({ password: false, created: 100, expires: 200, maxViews: 1 });
    expect(parseMeta(meta({ max_views: 100, expires: 100 + maxLifetime }), link).maxViews).toBe(100);
    expect(parseMeta(meta({ password: true }), { ...link, password: true }).password).toBe(true);
  });
  it.each([
    ['too large', new Uint8Array(257)],
    ['not cbor', new Uint8Array([0xff])],
    ['missing key', meta({}, 'created')],
    ['extra key (KDF parameter)', meta({ iterations: 1 })],
    ['version 2', meta({ v: 2 })],
    ['beginning of the id', meta({ id: link.id.slice(0, 15) })],
    ['empty id', meta({ id: new Uint8Array(0) })],
    ['id of another link', meta({ id: new Uint8Array(16).fill(6) })],
    ['id as text', meta({ id: 'x' })],
    ['password flag differs', meta({ password: true })],
    ['password not a bool', meta({ password: 1 })],
    ['created not a number', meta({ created: 'x' })],
    ['zero views', meta({ max_views: 0 })],
    ['too many views', meta({ max_views: 101 })],
    ['expires = created', meta({ expires: 100 })],
    ['lifetime too long', meta({ expires: 101 + maxLifetime })],
  ])('rejects %s', (_, b) => {
    expect(() => parseMeta(b, link)).toThrow(ShareError);
  });
});

const content = (patch: Record<string, Enc> = {}): Uint8Array =>
  encode({ v: 1, title: 'T', fields: [{ name: 'n', value: 'v', concealed: true }], pad: new Uint8Array(3), ...patch });

describe('parseContent', () => {
  it('decodes fields', () => {
    expect(parseContent(content())).toEqual({ title: 'T', fields: [{ name: 'n', value: 'v', concealed: true }] });
    expect(parseContent(content({ title: 't'.repeat(200) })).title.length).toBe(200);
  });
  it.each([
    ['not cbor', new Uint8Array([0xff])],
    ['version 2', content({ v: 2 })],
    ['fields not a list', content({ fields: 1 })],
    ['no fields', content({ fields: [] })],
    ['too many fields', content({ fields: Array.from({ length: 33 }, () => ({ name: '', value: '', concealed: false })) })],
    ['pad not bytes', content({ pad: 'x' })],
    ['pad not zero', content({ pad: new Uint8Array([0, 1]) })],
    ['title too long', content({ title: 't'.repeat(201) })],
    ['title not text', content({ title: 1 })],
    ['title not NFC', content({ title: 'Grüße' })],
    ['field with extra key', content({ fields: [{ name: 'n', value: 'v', concealed: true, x: 1 }] })],
    ['field not a map', content({ fields: [1] })],
    ['concealed not a bool', content({ fields: [{ name: 'n', value: 'v', concealed: 1 }] })],
    ['value too long', content({ fields: [{ name: 'n', value: 'v'.repeat(16385), concealed: false }] })],
  ])('rejects %s', (_, b) => {
    expect(() => parseContent(b)).toThrow(ShareError);
  });
});
