/**
 * What the forms of both pages have in common (share link and request link, with a mailed code and without): no
 * submit leaves the page, nothing is sent twice while an answer is outstanding, and after a failure that can be
 * retried the form is ready again. Plus the size limits, checked before any work on an oversized answer.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Fetch } from './api';
import { caeadGcmOpen, deriveKeys, passwordKey } from './crypto';
import { maxContent, maxMeta, parseContent, parseMeta, type Link } from './link';
import * as share from './page';
import { deriveKeys as requestKeys, passwordKey as requestPasswordKey } from './request/keys';
import { maxBlob, maxForm, maxTerms, parseForm, parseTerms } from './request/link';
import * as request from './request/page';
import { caeadSeal, encode, sealRequest, sealShare, url64 } from './test/helpers';

const subtle = globalThis.crypto.subtle;
const id = new Uint8Array(16).fill(4);
const key = new Uint8Array(32).fill(8);
const sk = new Uint8Array(32).fill(5);
const b64 = (b: Uint8Array): string => btoa(String.fromCharCode(...b));

let root: HTMLElement;
beforeEach(() => {
  root = document.createElement('div');
  document.body.replaceChildren(root);
});
afterEach(() => {
  document.body.replaceChildren();
});

/** A server whose answers the test gives one by one: requests wait until answer() or drop() is called. */
function manual(): { fetch: Fetch; sent: Record<string, string>[]; answer: (status: number, body?: Record<string, string>) => Promise<void>; drop: () => Promise<void> } {
  const waiting: ((r: Response | Promise<Response>) => void)[] = [];
  const sent: Record<string, string>[] = [];
  return {
    sent,
    fetch: (_, init) => {
      sent.push(JSON.parse(init.body as string) as Record<string, string>);
      return new Promise((resolve) => waiting.push(resolve));
    },
    drop: async () => {
      await vi.waitFor(() => { expect(waiting).toHaveLength(1); }, { interval: 1 });
      waiting.shift()!(Promise.reject(new TypeError('connection lost')));
    },
    answer: async (status, body = {}) => {
      await vi.waitFor(() => { expect(waiting).toHaveLength(1); }, { interval: 1 });
      waiting.shift()!(new Response(JSON.stringify(body), { status }));
    },
  };
}

/** Submits the form as a user would and checks that the browser does not send it anywhere. */
function submit(): void {
  const ev = new Event('submit', { cancelable: true });
  const form = root.querySelector('form')!;
  expect(form.noValidate).toBe(true); // the page's own messages, not the browser's
  form.dispatchEvent(ev);
  expect(ev.defaultPrevented).toBe(true);
}

const alertText = (): string => root.querySelector('[role="alert"]')?.textContent ?? '';
const button = (text: string): HTMLButtonElement => Array.from(root.querySelectorAll('button')).find((b) => b.textContent === text)!;
const settled = (check: () => void): Promise<void> => vi.waitFor(check, { interval: 1 });
/** Noon UTC on 14 June 2026, so the day is the same in every usual time zone. */
const term = { created: 1781438000, expires: 1781438400 };

const pages = {
  share: {
    messages: share.messages,
    show: share.messages.show,
    async start(s: ReturnType<typeof manual>, email: boolean): Promise<Record<string, string>> {
      const link: Link = { id, key, password: false, ...(email ? { email: true } : {}) };
      const keys = await deriveKeys(subtle, link, '');
      const { meta, blob } = await sealShare(link, { v: 1, title: 'WLAN', fields: [{ name: 'n', value: 'v', concealed: true }], pad: new Uint8Array(1) }, keys.enc, term);
      share.start(root, { hash: `#${url64(new Uint8Array([email ? 3 : 1, ...id, ...key]))}`, clearHash: () => undefined, origin: '', subtle, fetch: s.fetch, copy: () => Promise.resolve() });
      return { meta: b64(meta), blob: b64(blob) };
    },
    opened: (): boolean => root.querySelector('dl') !== null,
  },
  request: {
    messages: request.messages,
    show: request.messages.open,
    async start(s: ReturnType<typeof manual>, email: boolean): Promise<Record<string, string>> {
      const r = await sealRequest({ id, key, ...(email ? { email: true } : {}) }, sk, { purpose: 'Zugang', fields: [{ name: 'n', concealed: false }] }, term);
      request.start(root, { hash: `#${url64(new Uint8Array([email ? 3 : 1, ...id, ...key, ...r.link.pin]))}`, clearHash: () => undefined, origin: '', subtle, fetch: s.fetch });
      return { terms: b64(r.terms), blob: b64(r.blob) };
    },
    opened: (): boolean => root.querySelector('.purpose') !== null,
  },
};

describe.each(['share', 'request'] as const)('forms of the %s page', (name) => {
  const p = pages[name];

  it('open: one request at a time, ready again after a failure', async () => {
    const s = manual();
    const body = await p.start(s, false);
    expect(root.textContent).not.toContain(p.messages.mailHint);
    submit();
    expect(button(p.show).disabled).toBe(true);
    await s.answer(429);
    await settled(() => { expect(alertText()).toBe(p.messages.errors.limited); });
    expect(button(p.show).disabled).toBe(false);
    expect(root.querySelector('[role="status"]')?.textContent).toBe('');
    submit();
    expect(alertText()).toBe('');
    await s.drop();
    await settled(() => { expect(alertText()).toBe(p.messages.errors.network); });
    submit();
    await s.answer(200, body);
    await settled(() => { expect(p.opened()).toBe(true); });
    expect(s.sent).toHaveLength(3);
  });

  it('code: only six digits are sent, the field is ready again after a wrong code', async () => {
    const s = manual();
    const body = await p.start(s, true);
    submit();
    expect(button(p.messages.requestCode).disabled).toBe(true);
    await s.answer(500);
    await settled(() => { expect(alertText()).toBe(p.messages.errors.server); });
    expect(button(p.messages.requestCode).disabled).toBe(false);
    submit();
    await s.answer(200);
    await settled(() => { expect(root.querySelector('#code')).not.toBeNull(); });
    const code = root.querySelector<HTMLInputElement>('#code')!;
    expect(document.activeElement).toBe(code);
    // Nothing remembers or checks the code outside the page.
    expect([code.getAttribute('autocomplete'), code.getAttribute('spellcheck'), code.inputMode || code.getAttribute('inputmode')]).toEqual(['off', 'false', 'numeric']);
    for (const wrong of ['', '12345', '1234567', 'a123456', '123456a', '12 456', '１２３４５６']) {
      code.value = wrong;
      code.blur();
      submit();
      expect(alertText()).toBe(p.messages.errors.codeFormat);
      expect(document.activeElement).toBe(code);
      expect(button(p.show).disabled).toBe(false);
    }
    expect(s.sent).toHaveLength(2);

    code.value = ' 123456 ';
    code.blur();
    submit();
    expect(alertText()).toBe('');
    expect(button(p.show).disabled).toBe(true);
    await s.answer(401);
    await settled(() => { expect(alertText()).toBe(p.messages.errors.code); });
    expect(button(p.show).disabled).toBe(false);
    expect(document.activeElement).toBe(code);

    const resend = button(p.messages.resend);
    expect(resend.type).toBe('button');
    resend.click();
    expect(resend.disabled).toBe(true);
    expect(alertText()).toBe('');
    await s.answer(200);
    await settled(() => { expect(resend.disabled).toBe(false); });
    submit();
    await s.answer(200, body);
    await settled(() => { expect(p.opened()).toBe(true); });
    expect(s.sent.map((b) => b['code'])).toEqual([undefined, undefined, '123456', undefined, '123456']);
  });
});

describe('the shared content', () => {
  it('names its last day and stands for a concealed value with dots', async () => {
    const s = manual();
    const body = await pages.share.start(s, false);
    submit();
    await s.answer(200, body);
    await settled(() => { expect(pages.share.opened()).toBe(true); });
    expect(root.querySelector('p')?.textContent).toMatch(/14\. Juni 2026 um \d\d:\d\d/);
    const value = root.querySelector('.value')!;
    // Screen readers get the word, everybody else the dots.
    const hidden = (): void => {
      expect(value.querySelector('[aria-hidden="true"]')?.textContent).toBe('••••••••••••');
      expect(value.textContent).toBe(`••••••••••••${share.messages.hidden}`);
    };
    hidden();
    const toggle = root.querySelector<HTMLButtonElement>('[aria-expanded="false"]')!;
    expect(document.getElementById(toggle.getAttribute('aria-controls')!)).toBe(value);
    toggle.click();
    expect(value.textContent).toBe('v');
    toggle.click();
    hidden();
  });

  it('is refused with a warning if it does not have the form of a share', async () => {
    const s = manual();
    await pages.share.start(s, false);
    const link: Link = { id, key, password: false };
    const { meta, blob } = await sealShare(link, { v: 2 }, (await deriveKeys(subtle, link, '')).enc);
    submit();
    await s.answer(200, { meta: b64(meta), blob: b64(blob) });
    await settled(() => { expect(alertText()).toBe(share.messages.errors.tampered); });
    expect(root.querySelector('form')).toBeNull();
    // Meta of another link.
    const other = manual();
    await pages.share.start(other, false);
    submit();
    await other.answer(200, { meta: b64(new Uint8Array(3)), blob: b64(blob) });
    await settled(() => { expect(alertText()).toBe(share.messages.errors.tampered); });
  });
});

describe('the request form', () => {
  it('is refused with a warning if the terms or the form are not the ones of the link', async () => {
    const good = await sealRequest({ id, key }, sk, { purpose: 'Zugang', fields: [{ name: 'n', concealed: false }] }, term);
    const twice = await sealRequest({ id, key }, sk, { purpose: 'Zugang', fields: [{ name: 'n', concealed: false }, { name: 'n', concealed: false }] }, term);
    for (const [link, terms, blob] of [[good.link, new Uint8Array(3), good.blob], [good.link, good.terms, twice.blob], [twice.link, twice.terms, twice.blob]] as const) {
      const s = manual();
      request.start(root, { hash: `#${url64(new Uint8Array([1, ...id, ...key, ...link.pin]))}`, clearHash: () => undefined, origin: '', subtle, fetch: s.fetch });
      submit();
      await s.answer(200, { terms: b64(terms), blob: b64(blob) });
      await settled(() => { expect(alertText()).toBe(request.messages.errors.tampered); });
      expect(root.querySelector('form')).toBeNull();
    }
  });

  it('sends once at a time and can be sent again after a failure', async () => {
    const s = manual();
    const body = await pages.request.start(s, false);
    submit();
    await s.answer(200, body);
    await settled(() => { expect(pages.request.opened()).toBe(true); });
    expect(root.querySelector('.meta')?.textContent).toMatch(/14\. Juni 2026 um \d\d:\d\d/);
    root.querySelector('textarea')!.value = 'geheim';
    // The browser neither remembers the value nor sends it to a spelling service.
    const attrs = ['autocomplete', 'spellcheck'].map((a) => root.querySelector('textarea')!.getAttribute(a));
    expect(attrs).toEqual(['off', 'false']);
    submit();
    const send = button(request.messages.send);
    expect(send.disabled).toBe(true);
    await s.answer(500);
    await settled(() => { expect(alertText()).toBe(request.messages.errors.server); });
    expect(send.disabled).toBe(false);
    expect(root.querySelector('textarea')!.value).toBe('geheim');
    submit();
    const field = root.querySelector('textarea')!;
    await s.answer(200);
    await settled(() => { expect(root.querySelector('.done')).not.toBeNull(); });
    expect(field.value).toBe(''); // the value does not stay in memory with the removed form
  });

  it('refuses a form beyond the limit before any decryption', async () => {
    const r = await sealRequest({ id, key }, sk, { purpose: 'p', fields: [{ name: 'n', concealed: false }] });
    const digest = vi.spyOn(subtle, 'digest');
    for (const [size, calls] of [[maxBlob, 1], [maxBlob + 1, 0]] as const) {
      const blob = new Uint8Array(size).fill(1);
      const fetchFn: Fetch = () => Promise.resolve(new Response(JSON.stringify({ terms: b64(r.terms), blob: b64(blob) })));
      const keys = await requestKeys(subtle, r.link, '');
      digest.mockClear();
      await expect(request.open({ hash: '', clearHash: () => undefined, origin: '', subtle, fetch: fetchFn }, r.link, keys, '')).rejects.toMatchObject({ failure: 'integrity' });
      expect(digest).toHaveBeenCalledTimes(calls);
    }
    digest.mockRestore();
  });
});

describe('keys', () => {
  it('are never extractable', async () => {
    const keys: CryptoKey[] = [];
    const spied = new Proxy(subtle, { get: (t, k) => async (...args: unknown[]) => {
      const out = await (t[k as keyof SubtleCrypto] as (...a: unknown[]) => Promise<unknown>).apply(t, args);
      if (k === 'importKey') {
        keys.push(out as CryptoKey);
      } else if (k === 'generateKey') {
        keys.push((out as CryptoKeyPair).privateKey);
      }
      return out;
    } });
    const link: Link = { id, key, password: true };
    await deriveKeys(spied, link, 'x');
    const plain: Link = { id, key, password: false };
    const { meta, blob } = await sealShare(plain, { v: 1, title: '', fields: [{ name: '', value: '', concealed: true }], pad: new Uint8Array(0) }, (await deriveKeys(subtle, plain, '')).enc);
    await share.open({ hash: '', clearHash: () => undefined, origin: '', subtle: spied, copy: () => Promise.resolve(),
      fetch: () => Promise.resolve(new Response(JSON.stringify({ meta: b64(meta), blob: b64(blob) }))) }, plain,
      await deriveKeys(spied, plain, ''), '');
    const r = await sealRequest({ id, key }, sk, { purpose: 'p', fields: [{ name: 'n', concealed: false }] });
    const opened = await request.open({ hash: '', clearHash: () => undefined, origin: '', subtle: spied,
      fetch: () => Promise.resolve(new Response(JSON.stringify({ terms: b64(r.terms), blob: b64(r.blob) }))) }, r.link,
      await requestKeys(spied, r.link, ''), '');
    await request.sealValues(spied, r.link, opened, ['v']);
    expect(new Set(keys.map((k) => k.algorithm.name))).toEqual(new Set(['PBKDF2', 'HKDF', 'AES-GCM', 'HMAC', 'X25519']));
    expect(keys.filter((k) => k.type !== 'public' && k.extractable)).toEqual([]);
  });

  it('take a password of 1024 bytes and none longer', async () => {
    const reached = new Error('derivation started');
    const refusing = { importKey: () => Promise.reject(reached) } as unknown as SubtleCrypto;
    for (const derive of [passwordKey, requestPasswordKey]) {
      await expect(derive(refusing, 'ü'.repeat(512), id)).rejects.toBe(reached);
      await expect(derive(refusing, `${'ü'.repeat(512)}x`, id)).rejects.toMatchObject({ failure: 'password' });
    }
  });
});

describe('size limits', () => {
  it('open content of exactly the limit and nothing larger, without work on it', async () => {
    const ad = new Uint8Array(1);
    const full = await caeadSeal(key, 'share', ad, new Uint8Array(maxContent));
    expect(await caeadGcmOpen(subtle, key, 'share', ad, full)).toHaveLength(maxContent);
    const digest = vi.spyOn(subtle, 'digest');
    for (const sealed of [new Uint8Array(full.length + 1).fill(1), new Uint8Array(60).fill(1)]) {
      await expect(caeadGcmOpen(subtle, key, 'share', ad, sealed)).rejects.toMatchObject({ failure: 'integrity' });
    }
    expect(digest).not.toHaveBeenCalled();
    digest.mockRestore();
  });

  it('decode no oversized meta or terms', () => {
    const decode = vi.spyOn(TextDecoder.prototype, 'decode');
    const link = { id, key, password: false, pin: key };
    const oversized = (max: number): Uint8Array<ArrayBuffer> => encode({ v: 'x'.repeat(max) });
    expect(() => parseMeta(oversized(maxMeta), link)).toThrow();
    expect(() => parseTerms(oversized(maxTerms), link)).toThrow();
    expect(decode).not.toHaveBeenCalled();
    decode.mockRestore();
  });

  it('take a form of exactly 4096 bytes, 16 and 32 fields', () => {
    expect([maxForm, maxBlob, maxContent]).toEqual([4096, 4157, 65536]);
    const names = (n: number) => Array.from({ length: n }, (_, i) => ({ name: `f${String(i)}`, concealed: false }));
    const form = (n: number, pad: number) => encode({ v: 1, kem: 1, pk: key, purpose: 'p', fields: names(n), pad: new Uint8Array(pad) });
    const pad = maxForm - form(16, 300).length + 300;
    expect(form(16, pad)).toHaveLength(maxForm);
    expect(parseForm(form(16, pad)).fields).toHaveLength(16);
    expect(() => parseForm(form(16, pad + 1))).toThrow();
    expect(() => parseForm(form(17, 0))).toThrow();
    const content = (n: number) => encode({ v: 1, title: '', fields: names(n).map((f) => ({ ...f, value: '' })), pad: new Uint8Array(0) });
    expect(parseContent(content(32)).fields).toHaveLength(32);
    expect(() => parseContent(content(33))).toThrow();
  });
});
