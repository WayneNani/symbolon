import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import requestLink from '../../../spec/test-vectors/request-link.json';
import type { Fetch } from '../api';
import { expectAccessible, fromHex, toHex } from '../test/helpers';
import { hpkeOpen } from '../test/hpke-open';
import { deriveKeys } from './keys';
import { parseFragment } from './link';
import { messages, open, start, type Deps } from './page';

interface Vector { name: string; input: Record<string, string>; output?: Record<string, string>; valid: boolean }
const vectors = requestLink.vectors as Vector[];
const plain = vectors.find((v) => v.name === 'without password')!;
const withPassword = vectors.find((v) => v.valid && v.name !== 'without password')!;
const tampered = vectors.find((v) => v.name === 'blob modified')!;

function toBase64(hex: string): string {
  return btoa(String.fromCharCode(...fromHex(hex)));
}

interface Server { fetch: Fetch; bodies: Record<string, string>[]; urls: string[] }

/**
 * server answers OpenRequestLink with the vector's terms and form (or status open) and SubmitRequestLink with
 * status submit; it records the request bodies.
 */
function server(v: Vector, open = 200, submit = 200): Server {
  const s: Server = { bodies: [], urls: [], fetch: () => Promise.reject(new Error('unused')) };
  s.fetch = vi.fn((url: string, init: RequestInit) => {
    s.urls.push(url);
    s.bodies.push(JSON.parse(init.body as string) as Record<string, string>);
    if (url.endsWith('/OpenRequestLink')) {
      return Promise.resolve(new Response(JSON.stringify({ terms: toBase64(v.input['terms']!),
        blob: toBase64(v.input['blob']!) }), { status: open }));
    }
    return Promise.resolve(new Response('{}', { status: submit }));
  });
  return s;
}

let root: HTMLElement;

beforeEach(() => {
  root = document.createElement('div');
  root.id = 'app';
  document.body.replaceChildren(root);
  document.documentElement.lang = 'de';
  document.title = 'Symbolon – Anfrage';
});

afterEach(() => {
  document.body.replaceChildren();
});

function deps(v: Vector, fetchFn: Fetch, patch: Partial<Deps> = {}): Deps {
  return { hash: '#' + v.input['fragment']!, clearHash: vi.fn(), origin: 'https://vault.example.org',
    subtle: globalThis.crypto.subtle, fetch: fetchFn, ...patch };
}

const form = (): HTMLFormElement => root.querySelector('form')!;
const alertText = (): string => root.querySelector('[role="alert"]')?.textContent ?? '';
const submitted = (): void => { form().requestSubmit(); };
const fieldsShown = (): boolean => root.querySelector('#field-0') !== null;

/** opens the request and waits for the form with the fields. */
async function opened(): Promise<void> {
  submitted();
  await vi.waitFor(() => { expect(fieldsShown()).toBe(true); });
}

describe('submitter page', () => {
  it('opens only after the click, shows purpose and fields, and sends a submission only the requester can read', async () => {
    const s = server(plain);
    const d = deps(plain, s.fetch);
    start(root, d);
    expect(d.clearHash).toHaveBeenCalledOnce();
    expect(s.fetch).not.toHaveBeenCalled();
    expect(root.querySelector('input')).toBeNull();
    expect(root.querySelector('button')?.textContent).toBe(messages.open);
    await expectAccessible();
    submitted();
    expect(root.querySelector('[role="status"]')?.textContent).toBe(messages.working);
    await vi.waitFor(() => { expect(fieldsShown()).toBe(true); });
    expect(s.urls).toEqual(['https://vault.example.org/symbolon.v1.RequestLinkService/OpenRequestLink']);
    expect(root.querySelector('.purpose')?.textContent).toBe(plain.output!['purpose']);
    expect(root.textContent).toContain('höchstens 1 Einreichung.');
    expect(root.textContent).toContain(messages.verify);
    const concealed = root.querySelector<HTMLInputElement>('#field-1')!;
    expect(concealed.type).toBe('password');
    expect(root.querySelector('#field-0')?.tagName).toBe('TEXTAREA');
    for (const el of root.querySelectorAll('input, textarea')) {
      expect(el.getAttribute('autocomplete')).toBe('off');
      expect(el.getAttribute('spellcheck')).toBe('false');
    }
    await expectAccessible();
    const toggle = root.querySelector<HTMLButtonElement>('button[aria-pressed]')!;
    toggle.click();
    expect(concealed.type).toBe('text');
    expect(toggle.textContent).toBe(messages.hide);
    expect(toggle.getAttribute('aria-pressed')).toBe('true');
    toggle.click();
    expect(concealed.type).toBe('password');
    expect(toggle.textContent).toBe(messages.show);
    root.querySelector<HTMLTextAreaElement>('#field-0')!.value = 'admin';
    concealed.value = 'correct horse battery staple';
    root.querySelector<HTMLTextAreaElement>('#field-2')!.value = 'Grüße';
    expect(s.fetch).toHaveBeenCalledOnce();
    submitted();
    expect(root.querySelector('[role="status"]')?.textContent).toBe(messages.sending);
    await vi.waitFor(() => { expect(root.querySelector('.done')?.textContent).toBe(messages.sent); });
    expect(root.querySelector('form')).toBeNull();
    expect(root.textContent).not.toContain('correct horse');
    expect(s.urls[1]).toBe('https://vault.example.org/symbolon.v1.RequestLinkService/SubmitRequestLink');
    const body = s.bodies[1]!;
    expect(body['access']).toBe(s.bodies[0]!['access']);
    const b = (x: string) => Uint8Array.from(atob(x), (c) => c.charCodeAt(0));
    const link = parseFragment(plain.input['fragment']!);
    const info = new Uint8Array([...new TextEncoder().encode('symbolon/v1/request'), ...link.id]);
    const payload = await hpkeOpen(fromHex(plain.output!['sk']!), b(body['enc']!), info, link.pin, b(body['ct']!));
    expect(toHex(payload)).toBe(plain.output!['payload']);
    await expectAccessible();
  });

  it('asks for the password, lets a wrong password be retried and opens with the right one', async () => {
    let status = 403;
    const ok = server(withPassword);
    const fetchFn: Fetch = (url, init) => status === 403
      ? Promise.resolve(new Response('{}', { status: 403 }))
      : ok.fetch(url, init);
    start(root, deps(withPassword, fetchFn));
    const input = root.querySelector<HTMLInputElement>('input[type="password"]')!;
    expect(input.getAttribute('autocomplete')).toBe('off');
    expect(root.textContent).toContain(messages.passwordHint);
    await expectAccessible();
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.password); });
    input.value = 'falsch';
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.denied); });
    expect(root.querySelector('button')?.disabled).toBe(false);
    status = 200;
    input.value = 'Grüße aus web-01';
    await opened();
    expect(root.textContent).toContain('höchstens 3 Einreichungen.');
  });

  it.each([
    [404, messages.errors.gone, false],
    [429, messages.errors.limited, true],
    [500, messages.errors.server, true],
  ])('explains status %i of the fetch', async (status, text, retry) => {
    start(root, deps(plain, server(plain, status).fetch));
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(text); });
    expect(root.querySelector('form') !== null).toBe(retry);
  });

  it.each([
    [404, messages.errors.gone, false],
    [429, messages.errors.limited, true],
    [403, messages.errors.denied, true],
  ])('explains status %i of the submission', async (status, text, retry) => {
    start(root, deps(plain, server(plain, 200, status).fetch));
    await opened();
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(text); });
    expect(root.querySelector('form') !== null).toBe(retry);
    if (retry) {
      expect(root.querySelector<HTMLButtonElement>('form button[type="submit"]')?.disabled).toBe(false);
    }
  });

  it('refuses values that are too long and keeps the form', async () => {
    start(root, deps(plain, server(plain).fetch));
    await opened();
    root.querySelector<HTMLTextAreaElement>('#field-0')!.value = 'x'.repeat(9000);
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.payload); });
    expect(root.querySelector('form')).not.toBeNull();
  });

  it('explains an unreachable server', async () => {
    start(root, deps(plain, () => Promise.reject(new TypeError('offline'))));
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.network); });
  });

  it('refuses a changed form and shows nothing of it', async () => {
    start(root, deps(tampered, server(tampered).fetch));
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.tampered); });
    expect(root.querySelector('form')).toBeNull();
    expect(fieldsShown()).toBe(false);
    await expectAccessible();
  });

  it('refuses a damaged link before anything else and clears the fragment', async () => {
    const d = deps(plain, server(plain).fetch, { hash: '#AAAA' });
    start(root, d);
    expect(alertText()).toBe(messages.errors.link);
    expect(root.querySelector('form')).toBeNull();
    expect(d.clearHash).toHaveBeenCalledOnce();
    await expectAccessible();
  });

  it('refuses an oversized blob before decrypting', async () => {
    const big = { ...plain, input: { ...plain.input, blob: '00'.repeat(4158) } };
    const link = parseFragment(plain.input['fragment']!);
    await expect(open(deps(big, server(big).fetch), link, await deriveKeys(globalThis.crypto.subtle, link, ''), '')).rejects.toMatchObject({ failure: 'integrity' });
  });
});

describe('error mapping', () => {
  it('treats unknown errors as tampering', async () => {
    const failing = deps(plain, server(plain).fetch, {
      subtle: { importKey: () => Promise.reject(new Error('no crypto')) } as unknown as SubtleCrypto });
    start(root, failing);
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.tampered); });
  });
});
