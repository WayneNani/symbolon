import { afterEach, describe, expect, it, vi } from 'vitest';
import { messages } from './page';

afterEach(() => {
  document.body.replaceChildren();
  vi.unstubAllGlobals();
  vi.resetModules();
});

describe('main', () => {
  it('starts the page in #app with the browser as dependencies and clears the fragment', async () => {
    const app = document.createElement('div');
    app.id = 'app';
    document.body.replaceChildren(app);
    history.replaceState(null, '', '/share/#AAAA');
    const fetchFn = vi.fn(() => Promise.resolve(new Response('{}', { status: 404 })));
    vi.stubGlobal('fetch', fetchFn);
    await import('./main');
    expect(location.hash).toBe('');
    expect(location.pathname).toBe('/share/');
    expect(app.querySelector('[role="alert"]')?.textContent).toBe(messages.errors.link);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('fetches and copies through the browser APIs', async () => {
    const app = document.createElement('div');
    app.id = 'app';
    document.body.replaceChildren(app);
    const frag = btoa(String.fromCharCode(1, ...new Uint8Array(48))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    history.replaceState(null, '', '/share/#' + frag);
    const fetchFn = vi.fn(() => Promise.resolve(new Response('{}', { status: 404 })));
    vi.stubGlobal('fetch', fetchFn);
    await import('./main');
    app.querySelector('form')!.requestSubmit();
    await vi.waitFor(() => { expect(app.querySelector('[role="alert"]')?.textContent).toBe(messages.errors.gone); });
    expect(fetchFn).toHaveBeenCalledOnce();
    expect((fetchFn.mock.calls[0] as unknown as [string])[0]).toBe(location.origin + '/symbolon.v1.ShareLinkService/OpenShareLink');
  });

  it('copies with the clipboard API', async () => {
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const { browserDeps } = await import('./main');
    await browserDeps().copy('x');
    expect(writeText).toHaveBeenCalledWith('x');
  });

  it('does nothing without #app', async () => {
    document.body.replaceChildren();
    await import('./main');
    expect(document.body.childElementCount).toBe(0);
  });
});
