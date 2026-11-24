import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import requestLink from '../../../spec/test-vectors/request-link.json';
import type { Fetch } from '../api';
import { expectAccessible, fromHex } from '../test/helpers';
import { messages, start, type Deps } from './page';

// The submitter page for a request link with email (spec/18 §10.6): code request, code step, the code with the open
// and the submission.

interface Vector { name: string; input: Record<string, string>; output?: Record<string, string>; valid: boolean }
const vector = (requestLink.vectors as Vector[]).find((v) => v.name.startsWith('with email'))!;
const password = 'Grüße aus web-01';

const b64 = (hex: string): string => btoa(String.fromCharCode(...fromHex(hex)));

interface Server { fetch: Fetch; bodies: Record<string, string>[]; urls: string[]; code: number; open: number; submit: number }

function server(): Server {
  const s: Server = { bodies: [], urls: [], code: 200, open: 200, submit: 200,
    fetch: () => Promise.reject(new Error('unused')) };
  s.fetch = vi.fn((url: string, init: RequestInit) => {
    s.urls.push(url);
    s.bodies.push(JSON.parse(init.body as string) as Record<string, string>);
    if (url.endsWith('/SendRequestLinkCode')) {
      return Promise.resolve(new Response('{}', { status: s.code }));
    }
    if (url.endsWith('/OpenRequestLink')) {
      return Promise.resolve(new Response(JSON.stringify({ terms: b64(vector.input['terms']!), blob: b64(vector.input['blob']!) }),
        { status: s.open }));
    }
    return Promise.resolve(new Response('{}', { status: s.submit }));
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

function deps(fetchFn: Fetch): Deps {
  return { hash: '#' + vector.input['fragment']!, clearHash: vi.fn(), origin: 'https://vault.example.org',
    subtle: globalThis.crypto.subtle, fetch: fetchFn };
}

const alertText = (): string => root.querySelector('[role="alert"]')?.textContent ?? '';
const statusText = (): string => root.querySelector('[role="status"]')?.textContent ?? '';
const codeInput = (): HTMLInputElement | null => root.querySelector<HTMLInputElement>('#code');
const resend = (): HTMLButtonElement => [...root.querySelectorAll('button')].find((b) => b.textContent === messages.resend)!;

async function toCodeStep(): Promise<void> {
  root.querySelector<HTMLInputElement>('#password')!.value = password;
  root.querySelector('form')!.requestSubmit();
  await vi.waitFor(() => { expect(codeInput()).not.toBeNull(); });
}

function typeCode(code: string): void {
  codeInput()!.value = code;
  root.querySelector('form')!.requestSubmit();
}

async function toFields(s: Server): Promise<void> {
  await toCodeStep();
  s.open = 200;
  typeCode('424242');
  await vi.waitFor(() => { expect(root.querySelector('#field-0')).not.toBeNull(); });
}

function fillAndSend(): void {
  root.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>('[id^="field-"]').forEach((x) => { x.value = 'v'; });
  root.querySelector('form')!.requestSubmit();
}

describe('request link with email', () => {
  it('asks for a code, opens and submits with it', async () => {
    const s = server();
    start(root, deps(s.fetch));
    expect(root.querySelector('button')?.textContent).toBe(messages.requestCode);
    expect(root.textContent).toContain(messages.mailHint);
    await expectAccessible();
    await toCodeStep();
    expect(statusText()).toBe(messages.codeSent);
    expect(s.bodies.at(-1)!['mailKey']).toBe(b64(vector.output!['mail_key']!));
    await expectAccessible();
    typeCode('abc');
    expect(alertText()).toBe(messages.errors.codeFormat);
    s.open = 401;
    typeCode('424242');
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.code); });
    s.open = 200;
    typeCode('424242');
    await vi.waitFor(() => { expect(root.querySelector('#field-0')).not.toBeNull(); });
    expect(s.bodies.at(-1)!['code']).toBe('424242');
    fillAndSend();
    await vi.waitFor(() => { expect(root.textContent).toContain(messages.sent); });
    expect(s.urls.at(-1)).toBe('https://vault.example.org/symbolon.v1.RequestLinkService/SubmitRequestLink');
    expect(s.bodies.at(-1)!['code']).toBe('424242');
  });

  it('ends with a hint when the code expired before the submission', async () => {
    const s = server();
    start(root, deps(s.fetch));
    await toFields(s);
    s.submit = 401;
    fillAndSend();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.codeExpired); });
    expect(root.querySelector('form')).toBeNull();
    expect(statusText()).toBe('');
  });

  it('sends a new code and explains failures', async () => {
    const s = server();
    start(root, deps(s.fetch));
    await toCodeStep();
    resend().click();
    await vi.waitFor(() => { expect(resend().disabled).toBe(false); });
    expect(s.urls.filter((u) => u.endsWith('/SendRequestLinkCode')).length).toBe(2);
    s.code = 429;
    resend().click();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.limited); });
    s.code = 404;
    resend().click();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.gone); });
    expect(codeInput()).toBeNull();
  });

  it('ends when the request is gone at the code step or before it', async () => {
    const s = server();
    start(root, deps(s.fetch));
    await toCodeStep();
    s.open = 404;
    typeCode('424242');
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.gone); });
    expect(root.querySelector('form')).toBeNull();

    const t = server();
    t.code = 403;
    start(root, deps(t.fetch));
    root.querySelector<HTMLInputElement>('#password')!.value = 'falsch';
    root.querySelector('form')!.requestSubmit();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.denied); });
    t.code = 404;
    root.querySelector('form')!.requestSubmit();
    await vi.waitFor(() => { expect(alertText()).toBe(messages.errors.gone); });
    expect(root.querySelector('form')).toBeNull();
  });
});
