import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import shareLink from '../../spec/test-vectors/share-link.json';
import type { Fetch } from './api';
import { messages, open, start, type Deps } from './page';
import { deriveKeys } from './crypto';
import { expectAccessible, fromHex, sealShare } from './test/helpers';

interface Vector { name: string; input: Record<string, string>; valid: boolean }
const vectors = shareLink.vectors as Vector[];
const plain = vectors.find((v) => v.name === 'without password')!;
const withPassword = vectors.find((v) => v.valid && v.name !== 'without password')!;

function toBase64(hex: string): string {
  return btoa(String.fromCharCode(...fromHex(hex)));
}

/** server answers OpenShareLink with the vector's meta and ciphertext, or with the given status. */
function server(v: Vector, status = 200, blob?: string): Fetch {
  return vi.fn(() => Promise.resolve(new Response(
    JSON.stringify({ meta: toBase64(v.input['meta']!), blob: toBase64(blob ?? v.input['blob']!) }), { status })));
}

let root: HTMLElement;

beforeEach(() => {
  root = document.createElement('div');
  root.id = 'app';
  document.body.replaceChildren(root);
  document.documentElement.lang = 'de';
  document.title = 'Symbolon – geteilter Inhalt';
});

afterEach(() => {
  document.body.replaceChildren();
});

function deps(v: Vector, fetchFn: Fetch, patch: Partial<Deps> = {}): Deps {
  return { hash: '#' + v.input['fragment']!, clearHash: vi.fn(), origin: 'https://vault.example.org',
    subtle: globalThis.crypto.subtle, fetch: fetchFn, copy: vi.fn(() => Promise.resolve()), ...patch };
}

const form = (): HTMLFormElement => root.querySelector('form')!;
const alertText = (): string => root.querySelector('[role="alert"]')?.textContent ?? '';
const submitted = (): void => { form().requestSubmit(); };

describe('recipient page', () => {
  it('opens a link without password only after the click and renders the content', async () => {
    const fetchFn = server(plain);
    const d = deps(plain, fetchFn);
    start(root, d);
    expect(d.clearHash).toHaveBeenCalledOnce();
    expect(fetchFn).not.toHaveBeenCalled();
    expect(root.querySelector('input')).toBeNull();
    expect(root.querySelector('button')?.textContent).toBe(messages.show);
    await expectAccessible();
    submitted();
    expect(root.querySelector('[role="status"]')?.textContent).toBe(messages.working);
    await vi.waitFor(() => { expect(root.querySelector('dl')).not.toBeNull(); });
    expect(fetchFn).toHaveBeenCalledOnce();
    expect(root.querySelector('h1')?.textContent).toBe('WLAN web-01');
    expect(root.textContent).toContain('web-01');
    expect(root.textContent).toContain('höchstens 1 Abruf.');
    // The concealed password is not in the DOM before "Anzeigen".
    expect(root.textContent).not.toContain('correct horse battery staple');
    await expectAccessible();
    const toggle = root.querySelector<HTMLButtonElement>('button[aria-expanded]')!;
    toggle.click();
    expect(root.textContent).toContain('correct horse battery staple');
    expect(toggle.textContent).toBe(messages.hide);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    toggle.click();
    expect(root.textContent).not.toContain('correct horse battery staple');
    expect(toggle.textContent).toBe(messages.reveal);
    // Copy goes through the dependency; the status says so without the value.
    const copy = [...root.querySelectorAll('button')].find((b) => b.getAttribute('aria-label') === `Passwort: ${messages.copy}`)!;
    copy.click();
    await vi.waitFor(() => { expect(root.querySelector('[role="status"]')?.textContent).toBe(messages.copied); });
    expect(d.copy).toHaveBeenCalledWith('correct horse battery staple');
  });

  it('reports a failed copy', async () => {
    const d = deps(plain, server(plain), { copy: () => Promise.reject(new Error('denied')) });
    start(root, d);
    submitted();
    await vi.waitFor(() => { expect(root.querySelector('dl')).not.toBeNull(); });
    root.querySelector<HTMLButtonElement>('.actions button:last-child')!.click();
    await vi.waitFor(() => { expect(root.querySelector('[role="status"]')?.textContent).toBe(messages.copyFailed); });
  });

  it('asks for the password, lets a wrong password be retried and opens with the right one', async () => {
    let status = 403;
    const ok = server(withPassword);
    const fetchFn: Fetch = (url, init) => status === 403
      ? Promise.resolve(new Response('{}', { status: 403 }))
      : ok(url, init);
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
    await expectAccessible();
    status = 200;
    input.value = 'Grüße aus web-01';
    submitted();
    await vi.waitFor(() => { expect(root.querySelector('dl')).not.toBeNull(); });
    expect(root.textContent).toContain('höchstens 3 Abrufe.');
  });

  it.each([
    [404, messages.errors.gone, false],
    [429, messages.errors.limited, true],
    [500, messages.errors.server, true],
  ])('explains status %i', async (status, text, retry) => {
    start(root, deps(plain, server(plain, status)));
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(text); });
    expect(root.querySelector('form') !== null).toBe(retry);
  });

  it('explains an unreachable server', async () => {
    start(root, deps(plain, () => Promise.reject(new TypeError('offline'))));
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.network); });
  });

  it('refuses a changed ciphertext and shows nothing of it', async () => {
    const blob = plain.input['blob']!;
    const changed = blob.slice(0, 200) + (blob[200] === '0' ? '1' : '0') + blob.slice(201);
    start(root, deps(plain, server(plain, 200, changed)));
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.tampered); });
    expect(root.querySelector('form')).toBeNull();
    expect(root.querySelector('dl')).toBeNull();
    await expectAccessible();
  });

  it('refuses a damaged link before anything else and clears the fragment', async () => {
    const d = deps(plain, server(plain), { hash: '#AAAA' });
    start(root, d);
    expect(alertText()).toBe(messages.errors.link);
    expect(root.querySelector('form')).toBeNull();
    expect(d.clearHash).toHaveBeenCalledOnce();
    await expectAccessible();
  });

  it('refuses the meta of another link', async () => {
    const d = deps(plain, server(plain));
    const link = { id: new Uint8Array(16), key: new Uint8Array(32), password: false };
    await expect(open(d, link, await deriveKeys(d.subtle, link, ''), '')).rejects.toMatchObject({ failure: 'meta' });
  });

  it('shows an untitled content and unnamed fields with fallbacks', async () => {
    const link = { id: new Uint8Array(16).fill(4), key: new Uint8Array(32).fill(8), password: false };
    const keys = await deriveKeys(globalThis.crypto.subtle, link, '');
    const { meta, blob } = await sealShare(link, { v: 1, title: '', fields: [{ name: '', value: 'frei', concealed: false }],
      pad: new Uint8Array() }, keys.enc);
    const fetchFn: Fetch = () => Promise.resolve(new Response(JSON.stringify({
      meta: btoa(String.fromCharCode(...meta)), blob: btoa(String.fromCharCode(...blob)) })));
    const frag = btoa(String.fromCharCode(1, ...link.id, ...link.key)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    start(root, deps(plain, fetchFn, { hash: '#' + frag }));
    submitted();
    await vi.waitFor(() => { expect(root.querySelector('dl')).not.toBeNull(); });
    expect(root.querySelector('h1')?.textContent).toBe(messages.untitled);
    expect(root.querySelector('dt')?.textContent).toBe(messages.untitled);
    expect(root.querySelector('dd')?.textContent).toContain('frei');
    await expectAccessible();
  });
});

describe('error mapping', () => {
  it('treats unknown errors as tampering', async () => {
    const d = deps(plain, () => Promise.resolve({ ok: true, json: () => { throw new SyntaxError('x'); } } as unknown as Response));
    start(root, d);
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.server); });
    const failing = deps(plain, server(plain), { subtle: { importKey: () => Promise.reject(new Error('no crypto')) } as unknown as SubtleCrypto });
    start(root, failing);
    submitted();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.tampered); });
  });
});
