import { afterEach, describe, expect, it, vi } from 'vitest';
import { messages } from './request/page';

afterEach(() => {
  document.body.replaceChildren();
  vi.unstubAllGlobals();
  vi.resetModules();
});

describe('request-main', () => {
  it('starts the page in #app with the browser as dependencies and clears the fragment', async () => {
    const app = document.createElement('div');
    app.id = 'app';
    document.body.replaceChildren(app);
    history.replaceState(null, '', '/request/#AAAA');
    const fetchFn = vi.fn(() => Promise.resolve(new Response('{}', { status: 404 })));
    vi.stubGlobal('fetch', fetchFn);
    await import('./request-main');
    expect(location.hash).toBe('');
    expect(location.pathname).toBe('/request/');
    expect(app.querySelector('[role="alert"]')?.textContent).toBe(messages.errors.link);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('fetches through the browser API after the click', async () => {
    const app = document.createElement('div');
    app.id = 'app';
    document.body.replaceChildren(app);
    const frag = btoa(String.fromCharCode(1, ...new Uint8Array(80))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    history.replaceState(null, '', '/request/#' + frag);
    const fetchFn = vi.fn(() => Promise.resolve(new Response('{}', { status: 404 })));
    vi.stubGlobal('fetch', fetchFn);
    await import('./request-main');
    app.querySelector('form')!.requestSubmit();
    await vi.waitFor(() => { expect(app.querySelector('[role="alert"]')?.textContent).toBe(messages.errors.gone); });
    expect(fetchFn).toHaveBeenCalledOnce();
    expect((fetchFn.mock.calls[0] as unknown as [string])[0]).toBe(location.origin + '/symbolon.v1.RequestLinkService/OpenRequestLink');
  });

  it('does nothing without #app', async () => {
    document.body.replaceChildren();
    await import('./request-main');
    expect(document.body.childElementCount).toBe(0);
  });
});
