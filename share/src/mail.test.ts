import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import shareLink from '../../spec/test-vectors/share-link.json';
import type { Fetch } from './api';
import { messages, start, type Deps } from './page';
import { expectAccessible, fromHex } from './test/helpers';

// The recipient page for a share link with email (spec/18 §10.6): code request, code step, open with the code.

interface Vector { name: string; input: Record<string, string>; output?: Record<string, string>; valid: boolean }
const vector = (shareLink.vectors as Vector[]).find((v) => v.name.startsWith('with email'))!;
const password = 'Grüße aus web-01';

const b64 = (hex: string): string => btoa(String.fromCharCode(...fromHex(hex)));

interface Server { fetch: Fetch; bodies: Record<string, string>[]; urls: string[]; code: number; open: number }

function server(): Server {
  const s: Server = { bodies: [], urls: [], code: 200, open: 200, fetch: () => Promise.reject(new Error('unused')) };
  s.fetch = vi.fn((url: string, init: RequestInit) => {
    s.urls.push(url);
    const body = JSON.parse(init.body as string) as Record<string, string>;
    s.bodies.push(body);
    if (url.endsWith('/SendShareLinkCode')) {
      return Promise.resolve(new Response('{}', { status: s.code }));
    }
    return Promise.resolve(new Response(JSON.stringify({ meta: b64(vector.input['meta']!), blob: b64(vector.input['blob']!) }),
      { status: s.open }));
  });
  return s;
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

function deps(fetchFn: Fetch): Deps {
  return { hash: '#' + vector.input['fragment']!, clearHash: vi.fn(), origin: 'https://vault.example.org',
    subtle: globalThis.crypto.subtle, fetch: fetchFn, copy: vi.fn(() => Promise.resolve()) };
}

const alertText = (): string => root.querySelector('[role="alert"]')?.textContent ?? '';
const statusText = (): string => root.querySelector('[role="status"]')?.textContent ?? '';
const codeInput = (): HTMLInputElement | null => root.querySelector<HTMLInputElement>('#code');
const resend = (): HTMLButtonElement => [...root.querySelectorAll('button')].find((b) => b.textContent === messages.resend)!;

/** requests a code with the password and waits for the code step. */
async function toCodeStep(): Promise<void> {
  root.querySelector<HTMLInputElement>('#password')!.value = password;
  root.querySelector('form')!.requestSubmit();
  await vi.waitFor(() => { expect(codeInput()).not.toBeNull(); });
}

function typeCode(code: string): void {
  codeInput()!.value = code;
  root.querySelector('form')!.requestSubmit();
}

describe('share link with email', () => {
  it('asks for a code, sends the address key, opens with the mailed code only', async () => {
    const s = server();
    start(root, deps(s.fetch));
    expect(root.querySelector('button')?.textContent).toBe(messages.requestCode);
    expect(root.textContent).toContain(messages.mailHint);
    expect(s.fetch).not.toHaveBeenCalled();
    await expectAccessible();
    s.code = 403;
    root.querySelector<HTMLInputElement>('#password')!.value = 'falsch';
    root.querySelector('form')!.requestSubmit();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.denied); });
    expect(root.querySelector<HTMLButtonElement>('button')!.disabled).toBe(false);
    s.code = 200;
    await toCodeStep();
    expect(statusText()).toBe(messages.codeSent);
    expect(s.urls.at(-1)).toBe('https://vault.example.org/symbolon.v1.ShareLinkService/SendShareLinkCode');
    expect(s.bodies.at(-1)!['mailKey']).toBe(b64(vector.output!['mail_key']!));
    expect(s.bodies.at(-1)!['code']).toBeUndefined();
    expect(codeInput()!.getAttribute('autocomplete')).toBe('off');
    expect(codeInput()!.getAttribute('inputmode')).toBe('numeric');
    expect(document.activeElement).toBe(codeInput());
    await expectAccessible();

    typeCode(' 12 ');
    expect(alertText()).toBe(messages.errors.codeFormat);
    expect(s.urls.length).toBe(2);
    s.open = 401;
    typeCode('123456');
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.code); });
    expect(codeInput()).not.toBeNull();
    s.open = 200;
    typeCode(' 654321 ');
    await vi.waitFor(() => { expect(root.querySelector('dl')).not.toBeNull(); });
    expect(s.bodies.at(-1)!['code']).toBe('654321');
    expect(root.textContent).not.toContain(vector.output!['address']!);
  });

  it('sends a new code on request and explains the limits', async () => {
    const s = server();
    start(root, deps(s.fetch));
    await toCodeStep();
    statusText();
    resend().click();
    await vi.waitFor(() => { expect(resend().disabled).toBe(false); });
    expect(s.urls.filter((u) => u.endsWith('/SendShareLinkCode')).length).toBe(2);
    expect(statusText()).toBe(messages.codeSent);
    s.code = 429;
    resend().click();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.limited); });
    expect(resend().disabled).toBe(false);
    s.code = 404;
    resend().click();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.gone); });
    expect(codeInput()).toBeNull();
  });

  it('ends when the link is gone at the code step or before it', async () => {
    const s = server();
    start(root, deps(s.fetch));
    await toCodeStep();
    s.open = 404;
    typeCode('123456');
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.gone); });
    expect(root.querySelector('form')).toBeNull();

    const t = server();
    t.code = 404;
    start(root, deps(t.fetch));
    root.querySelector<HTMLInputElement>('#password')!.value = password;
    root.querySelector('form')!.requestSubmit();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.gone); });
    expect(root.querySelector('form')).toBeNull();
  });
});
