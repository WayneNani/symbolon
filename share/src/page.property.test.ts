/**
 * The two pages against a hostile server and any content (spec/08 §6, SL-8, SL-19; spec/18 §4, §8, RL-1, RL-19):
 * nothing changed on the way is ever shown, what is shown is text, and what is sent reaches only the requester.
 */
import { describe, expect, it, vi } from 'vitest';
import type { Fetch } from './api';
import { concat, deriveKeys, label } from './crypto';
import { ShareError, type Content, type Link } from './link';
import { open, start } from './page';
import { deriveKeys as requestKeys } from './request/keys';
import { RequestError } from './request/link';
import { open as openRequest, start as startRequest } from './request/page';
import { decode, exactMap } from './cbor';
import { sealRequest, sealShare, toHex, url64 } from './test/helpers';
import { hpkeOpen } from './test/hpke-open';
import { bytes, fc, scaled, text } from './test/property';

const subtle = globalThis.crypto.subtle;
const origin = 'https://vault.example.org';
type Bytes = Uint8Array<ArrayBuffer>;

const base64 = (b: Uint8Array): string => btoa(String.fromCharCode(...b));
const answer = (o: Record<string, Uint8Array>): Fetch => () =>
  Promise.resolve(new Response(JSON.stringify(Object.fromEntries(Object.entries(o).map(([k, v]) => [k, base64(v)])))));

/** One change a server (or a broken transport) can make to a byte string. */
const change = fc.oneof(
  fc.tuple(fc.nat(), fc.integer({ min: 1, max: 255 })).map(([at, mask]) => (b: Bytes): Bytes => b.map((x, i) => (i === at % b.length ? x ^ mask : x))),
  fc.nat().map((at) => (b: Bytes): Bytes => b.slice(0, at % b.length)),
  fc.integer({ min: 0, max: 255 }).map((x) => (b: Bytes): Bytes => concat(b, new Uint8Array([x]))),
);

const nfc = (max: number) => text(max).map((s) => s.normalize('NFC'));
const content: fc.Arbitrary<Content> = fc.record({
  title: nfc(30),
  fields: fc.array(fc.record({ name: nfc(20), value: nfc(40), concealed: fc.boolean() }), { minLength: 1, maxLength: 4 }),
});
const secret = fc.record({ id: bytes(16), key: bytes(32) });

async function share(link: Link, c: Content): Promise<{ meta: Bytes; blob: Bytes }> {
  const keys = await deriveKeys(subtle, link, '');
  return sealShare(link, { v: 1, title: c.title, fields: c.fields.map((f) => ({ ...f })), pad: new Uint8Array(3) }, keys.enc);
}

const tags = ['MAIN', 'H1', 'H2', 'P', 'DL', 'DT', 'DD', 'SPAN', 'BUTTON', 'FORM', 'DIV', 'LABEL', 'INPUT', 'TEXTAREA'];
const strangers = (root: HTMLElement): string[] => Array.from(root.querySelectorAll('*'), (e) => e.tagName).filter((t) => !tags.includes(t));

/** Whether a string is anywhere in the DOM: in a text node, an attribute or a form control. */
const inDom = (root: HTMLElement, s: string): boolean => root.textContent.includes(s) ||
  Array.from(root.querySelectorAll('*')).some((e) => Array.from(e.attributes).some((a) => a.value.includes(s)));

describe('share page (properties)', () => {
  it('opens the untouched answer and refuses every change of meta, ciphertext or link', async () => {
    await fc.assert(
      fc.asyncProperty(secret, content, change, fc.nat(383), async (s, c, f, at) => {
        const link: Link = { ...s, password: false };
        const { meta, blob } = await share(link, c);
        const run = async (m: Bytes, b: Bytes, l = link) =>
          open({ hash: '', clearHash: () => undefined, origin, subtle, fetch: answer({ meta: m, blob: b }), copy: () => Promise.resolve() }, l,
            await deriveKeys(subtle, l, ''), '');
        expect((await run(meta, blob)).content).toEqual(c);
        const flip = (b: Bytes): Bytes => b.map((x, i) => (i === (at >> 3) % b.length ? x ^ (1 << (at & 7)) : x));
        for (const r of await Promise.allSettled([run(f(meta), blob), run(meta, f(blob)), run(meta, blob, { ...link, key: flip(link.key) }),
          run(meta, blob, { ...link, id: flip(link.id) }), run(meta, blob, { ...link, email: true })])) {
          expect(r.status === 'rejected' && r.reason instanceof ShareError).toBe(true);
        }
      }),
      scaled(0.5),
    );
  });

  it('shows the content as text, and a concealed value only while it is revealed', async () => {
    await fc.assert(
      fc.asyncProperty(secret, content, async (s, c) => {
        // A marker makes every value findable; the text around it stays arbitrary.
        const marked = { ...c, fields: c.fields.map((f, i) => ({ ...f, value: `${f.value}#value-${String(i)}!`.normalize('NFC') })) };
        const { meta, blob } = await share({ ...s, password: false }, marked);
        const root = document.createElement('div');
        const copied: string[] = [];
        start(root, { hash: `#${url64(concat(new Uint8Array([1]), s.id, s.key))}`, clearHash: () => undefined, origin, subtle, fetch: answer({ meta, blob }),
          copy: (t) => Promise.resolve(void copied.push(t)) });
        root.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
        await vi.waitFor(() => { expect(root.querySelector('dl')).not.toBeNull(); }, { interval: 1 });
        expect(root.querySelector('h1')?.textContent).toBe(c.title === '' ? 'Geteilter Inhalt' : c.title);
        expect(Array.from(root.querySelectorAll('dt'), (e) => e.textContent)).toEqual(c.fields.map((f) => (f.name === '' ? 'Geteilter Inhalt' : f.name)));
        expect(strangers(root)).toEqual([]);
        marked.fields.forEach((f, i) => {
          const row = root.querySelectorAll('dd')[i]!;
          const value = row.querySelector('.value')!;
          const [first, second] = Array.from(row.querySelectorAll('button'));
          if (f.concealed) {
            expect(inDom(root, `#value-${String(i)}!`)).toBe(false);
            first!.click();
            expect(value.textContent).toBe(f.value);
            first!.click();
            expect(inDom(root, `#value-${String(i)}!`)).toBe(false);
          } else {
            expect(value.textContent).toBe(f.value);
          }
          (second ?? first)!.click();
          expect(copied.at(-1)).toBe(f.value);
        });
        expect(strangers(root)).toEqual([]);
      }),
      scaled(0.3),
    );
  });
});

const form = fc.record({
  purpose: nfc(40).filter((s) => s !== ''),
  fields: fc.uniqueArray(fc.record({ name: nfc(20).filter((s) => s !== ''), concealed: fc.boolean() }), { minLength: 1, maxLength: 4, selector: (f) => f.name }),
});
describe('request page (properties)', () => {
  it('opens the untouched answer and refuses every change of terms, form or link', async () => {
    await fc.assert(
      fc.asyncProperty(secret, bytes(32), form, form, change, async (s, sk, f, other, ch) => {
        const { link, terms, blob } = await sealRequest(s, sk, f);
        const run = async (t: Bytes, b: Bytes, l = link) =>
          openRequest({ hash: '', clearHash: () => undefined, origin, subtle, fetch: answer({ terms: t, blob: b }) }, l,
            await requestKeys(subtle, l, ''), '');
        const got = await run(terms, blob);
        expect({ purpose: got.form.purpose, fields: got.form.fields }).toEqual(f);
        // A form that was sealed correctly but is not the one the link names (RL-1: who knows K_link cannot swap it).
        const swapped = await sealRequest(s, sk.map((x, i) => (i === 8 ? x ^ 1 : x)), other);
        for (const r of await Promise.allSettled([run(ch(terms), blob), run(terms, ch(blob)), run(swapped.terms, swapped.blob),
          run(terms, blob, { ...link, pin: ch(link.pin) }), run(terms, blob, { ...link, key: ch(link.key) }), run(terms, blob, { ...link, id: ch(link.id) })])) {
          expect(r.status === 'rejected' && r.reason instanceof RequestError).toBe(true);
        }
      }),
      scaled(0.4),
    );
  });

  it('shows purpose and names as text and sends the values only sealed to the requester', async () => {
    await fc.assert(
      fc.asyncProperty(secret, bytes(32), form, fc.array(text(30), { minLength: 4, maxLength: 4 }), async (s, sk, f, typed) => {
        const { link, terms, blob } = await sealRequest(s, sk, f);
        const bodies: Record<string, string>[] = [];
        const server: Fetch = (url, init) => {
          bodies.push(JSON.parse(init.body as string) as Record<string, string>);
          return url.endsWith('/OpenRequestLink') ? answer({ terms, blob })(url, init) : Promise.resolve(new Response('{}'));
        };
        const root = document.createElement('div');
        startRequest(root, { hash: `#${url64(concat(new Uint8Array([1]), link.id, link.key, link.pin))}`, clearHash: () => undefined, origin, subtle, fetch: server });
        const submit = (): void => { root.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true })); };
        submit();
        await vi.waitFor(() => { expect(root.querySelector('.purpose')).not.toBeNull(); }, { interval: 1 });
        expect(root.querySelector('.purpose')?.textContent).toBe(f.purpose);
        expect(Array.from(root.querySelectorAll('label'), (e) => e.textContent)).toEqual(f.fields.map((x) => x.name));
        expect(strangers(root)).toEqual([]);
        const controls = Array.from(root.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>('input, textarea'));
        expect(controls.map((e) => e instanceof HTMLInputElement && e.type === 'password')).toEqual(f.fields.map((x) => x.concealed));
        controls.forEach((e, i) => { e.value = typed[i]!; });
        const values = controls.map((e) => e.value.normalize('NFC')); // the DOM drops line breaks in an <input>
        expect(bodies).toHaveLength(1);
        submit();
        await vi.waitFor(() => { expect(root.querySelector('.done')).not.toBeNull(); }, { interval: 1 });
        expect(bodies).toHaveLength(2);
        const sent = bodies[1]!;
        expect(Object.keys(sent).sort()).toEqual(['access', 'ct', 'enc', 'id']);
        const raw = (k: string): Bytes => Uint8Array.from(atob(sent[k]!), (x) => x.charCodeAt(0));
        const pt = await hpkeOpen(sk, raw('enc'), concat(label('request'), link.id), link.pin, raw('ct'));
        expect(exactMap(decode(pt), ['v', 'values', 'pad']).get('values')).toEqual(values);
        expect(toHex(raw('id'))).toBe(toHex(link.id));
        // The link secret and the form key never leave the browser.
        expect(raw('access')).toHaveLength(32);
        expect([toHex(link.key), toHex((await requestKeys(subtle, link, '')).form)]).not.toContain(toHex(raw('access')));
      }),
      scaled(0.3),
    );
  });
});
