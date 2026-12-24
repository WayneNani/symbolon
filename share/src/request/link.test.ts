import { describe, expect, it } from 'vitest';
import { encode, type Enc } from '../test/helpers';
import { fragmentLength, maxFields, maxForm, maxLifetime, maxName, maxPurpose, maxSubmissions, maxTerms, parseForm,
  parseFragment, parseTerms, type Link } from './link';

const b64url = (b: Uint8Array): string => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_')
  .replace(/=+$/, '');

function fragment(mode: number): string {
  return b64url(new Uint8Array([mode, ...new Uint8Array(80).fill(3)]));
}

const link: Link = { id: new Uint8Array(16).fill(1), key: new Uint8Array(32), password: false, pin: new Uint8Array(32) };

function terms(patch: Record<string, Enc> = {}, drop?: string): Uint8Array<ArrayBuffer> {
  const t: Record<string, Enc> = { v: 1, id: link.id, password: false, created: 100, expires: 200, max_submissions: 1,
    ...patch };
  return encode(Object.fromEntries(Object.entries(t).filter(([k]) => k !== drop)));
}

function form(patch: Record<string, Enc> = {}): Record<string, Enc> {
  return { v: 1, kem: 1, pk: new Uint8Array(32).fill(9), purpose: 'p', fields: [{ name: 'a', concealed: true }],
    pad: new Uint8Array(), ...patch };
}

describe('parseFragment', () => {
  it('accepts the email modes (spec/18 MC-1)', () => {
    expect(parseFragment(fragment(3))).toMatchObject({ password: false, email: true });
    expect(parseFragment(fragment(4))).toMatchObject({ password: true, email: true });
  });

  it('accepts both modes', () => {
    expect(parseFragment(fragment(1)).password).toBe(false);
    const l = parseFragment(fragment(2));
    expect(l.password).toBe(true);
    expect(l.id.length).toBe(16);
    expect(l.key.length).toBe(32);
    expect(l.pin.length).toBe(32);
  });

  it.each([
    ['empty', ''],
    ['short', fragment(1).slice(1)],
    ['long', fragment(1) + 'A'],
    ['invalid character', '!' + fragment(1).slice(1)],
    ['mode 0', fragment(0)],
    ['mode 5', fragment(5)],
  ])('rejects %s', (_, f) => {
    expect(() => parseFragment(f)).toThrow(expect.objectContaining({ failure: 'link' }) as Error);
  });

  it('has the length of 81 bytes', () => {
    expect(fragment(1).length).toBe(fragmentLength);
  });
});

describe('parseTerms', () => {
  it('accepts valid terms and limits', () => {
    expect(parseTerms(terms(), link)).toEqual({ password: false, created: 100, expires: 200, maxSubmissions: 1 });
    expect(parseTerms(terms({ max_submissions: maxSubmissions, expires: 100 + maxLifetime }), link).maxSubmissions)
      .toBe(maxSubmissions);
  });

  it.each([
    ['too long', new Uint8Array(maxTerms + 1)],
    ['not CBOR', new Uint8Array([0xff])],
    ['missing key', terms({}, 'created')],
    ['extra key', terms({ kdf: 1 })],
    ['version', terms({ v: 2 })],
    ['id not bytes', terms({ id: 'x' })],
    ['other id', terms({ id: new Uint8Array(16) })],
    ['beginning of the id', terms({ id: link.id.slice(0, 15) })],
    ['empty id', terms({ id: new Uint8Array(0) })],
    ['password not boolean', terms({ password: 1 })],
    ['password mode', terms({ password: true })],
    ['created not a number', terms({ created: 'x' })],
    ['no submissions', terms({ max_submissions: 0 })],
    ['too many submissions', terms({ max_submissions: maxSubmissions + 1 })],
    ['expired', terms({ expires: 100 })],
    ['too long lifetime', terms({ expires: 101 + maxLifetime })],
  ])('rejects %s', (_, b) => {
    expect(() => parseTerms(b, link)).toThrow(expect.objectContaining({ failure: 'terms' }) as Error);
  });
});

describe('parseForm', () => {
  it('accepts a valid form and limits', () => {
    const f = parseForm(encode(form()));
    expect(f.purpose).toBe('p');
    expect(f.fields).toEqual([{ name: 'a', concealed: true }]);
    const many = Array.from({ length: maxFields }, (_, i) => ({ name: `f${i}`, concealed: false }));
    expect(parseForm(encode(form({ fields: many, purpose: 'p'.repeat(maxPurpose) }))).fields.length).toBe(maxFields);
    expect(parseForm(encode(form({ fields: [{ name: 'n'.repeat(maxName), concealed: false }] }))).fields[0]!.name.length)
      .toBe(maxName);
  });

  it.each([
    ['not CBOR', new Uint8Array([0xff])],
    ['extra key', encode({ ...form(), extra: 1 })],
    ['too long', encode(form({ pad: new Uint8Array(maxForm) }))],
    ['version', encode(form({ v: 2 }))],
    ['suite', encode(form({ kem: 2 }))],
    ['key not bytes', encode(form({ pk: 'x' }))],
    ['short key', encode(form({ pk: new Uint8Array(31) }))],
    ['fields not a list', encode(form({ fields: 'x' }))],
    ['no fields', encode(form({ fields: [] }))],
    ['too many fields', encode(form({ fields: Array.from({ length: maxFields + 1 }, (_, i) => ({ name: `f${i}`, concealed: false })) }))],
    ['pad not bytes', encode(form({ pad: 'x' }))],
    ['pad not zero', encode(form({ pad: new Uint8Array([1]) }))],
    ['empty purpose', encode(form({ purpose: '' }))],
    ['purpose not text', encode(form({ purpose: 1 }))],
    ['long purpose', encode(form({ purpose: 'p'.repeat(maxPurpose + 1) }))],
    ['purpose not NFC', encode(form({ purpose: 'é' }))],
    ['field not a map', encode(form({ fields: ['x'] }))],
    ['field extra key', encode(form({ fields: [{ name: 'a', concealed: true, x: 1 }] }))],
    ['concealed not boolean', encode(form({ fields: [{ name: 'a', concealed: 1 }] }))],
    ['long name', encode(form({ fields: [{ name: 'n'.repeat(maxName + 1), concealed: true }] }))],
    ['duplicate name', encode(form({ fields: [{ name: 'a', concealed: true }, { name: 'a', concealed: false }] }))],
  ])('rejects %s', (_, b) => {
    expect(() => parseForm(b)).toThrow(expect.objectContaining({ failure: 'form' }) as Error);
  });
});
