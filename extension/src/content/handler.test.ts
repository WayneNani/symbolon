import { describe, expect, it, vi } from 'vitest';
import { fakeLayout, load } from '../test/layout';
import { answer, documentOrigin, watchSubmits, windowOrigin } from './handler';

const ORIGIN = 'https://login.example.org';
const page = `<form action="/s"><input id="u" data-rect="0 0 100 20"><input id="p" type="password" data-rect="0 30 100 20"></form>`;

describe('content handler', () => {
  it('detects without values, fills, reads only on its own origin', () => {
    load(page);
    const layout = fakeLayout();
    expect(answer(document, layout, ORIGIN, { kind: 'detect' })).toEqual({ password: true, username: true, otp: false, target: null, blocked: false, code: { target: null, blocked: false } });
    expect(answer(document, layout, ORIGIN, { kind: 'read', origin: ORIGIN })).toBeNull();
    expect(answer(document, layout, ORIGIN, { kind: 'fill', origin: ORIGIN, username: 'a', password: 'b', allowTarget: null })).toBe('filled');
    expect(answer(document, layout, ORIGIN, { kind: 'read', origin: ORIGIN })).toEqual({ username: 'a', password: 'b' });
    expect(answer(document, layout, ORIGIN, { kind: 'read', origin: 'https://other.example' })).toBeNull();
    expect(answer(document, layout, ORIGIN, { kind: 'fill-code', origin: ORIGIN, code: '1', allowTarget: null })).toBe('no-field');
    load('<input id="p" type="password" data-rect="0 0 100 20">');
    (document.querySelector('#p') as HTMLInputElement).value = 'x';
    expect(answer(document, fakeLayout(), ORIGIN, { kind: 'read', origin: ORIGIN })).toEqual({ username: '', password: 'x' });
  });

  it('says which fields a page has', () => {
    load('<input id="otp" autocomplete="one-time-code" data-rect="0 0 100 20">');
    expect(answer(document, fakeLayout(), ORIGIN, { kind: 'detect' })).toEqual({ password: false, username: false, otp: true, target: null, blocked: false, code: { target: null, blocked: false } });
    expect(answer(document, fakeLayout(), ORIGIN, { kind: 'read', origin: ORIGIN })).toBeNull();
  });

  it('passes the confirmed target of a code on', () => {
    load('<form action="https://verify.example.net/"><input id="otp" autocomplete="one-time-code" data-rect="0 0 100 20"></form>');
    expect(answer(document, fakeLayout(), ORIGIN, { kind: 'detect' })).toMatchObject({ target: null, blocked: false, code: { target: 'https://verify.example.net', blocked: false } });
    const send = (allowTarget: string | null) => answer(document, fakeLayout(), ORIGIN, { kind: 'fill-code', origin: ORIGIN, code: '1', allowTarget });
    expect([send(null), send('https://verify.example.net')]).toEqual(['target', 'filled']);
  });

  it('sees a submit whose event the page stops', () => {
    load(page);
    const report = vi.fn();
    watchSubmits(document, fakeLayout(), () => ORIGIN, report);
    const form = document.querySelector('form')!;
    (document.querySelector('#p') as HTMLInputElement).value = 'secret';
    form.addEventListener('submit', (e) => {
      e.stopPropagation();
    });
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    expect(report).toHaveBeenCalledWith({ username: '', password: 'secret' });
  });

  it('reports submits with a password and nothing else', () => {
    load(page);
    const report = vi.fn();
    let origin: string | null = ORIGIN;
    watchSubmits(document, fakeLayout(), () => origin, report);
    const form = document.querySelector('form')!;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    expect(report).not.toHaveBeenCalled();
    (document.querySelector('#u') as HTMLInputElement).value = 'alice';
    (document.querySelector('#p') as HTMLInputElement).value = 'secret';
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    expect(report).toHaveBeenCalledWith({ username: 'alice', password: 'secret' });
    document.dispatchEvent(new Event('submit'));
    expect(report).toHaveBeenCalledTimes(1);
    // A sandboxed document reports nothing.
    origin = null;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    expect(report).toHaveBeenCalledTimes(1);
  });

  it('acts only for a document with a tuple origin equal to its URL (BX-21)', () => {
    expect(documentOrigin(ORIGIN, ORIGIN)).toBe(ORIGIN);
    expect(documentOrigin('null', ORIGIN)).toBeNull(); // CSP sandbox: opaque, the URL still names the site
    expect(documentOrigin('https://other.example', ORIGIN)).toBeNull();
    expect(documentOrigin('null', 'null')).toBeNull();
    // The content script's own window: jsdom's origin is the page's; stubbed opaque it is refused.
    expect(windowOrigin(window)).toBe(ORIGIN);
    vi.spyOn(window, 'origin', 'get').mockReturnValue('null');
    expect(window.location.origin).toBe(ORIGIN);
    expect(windowOrigin(window)).toBeNull();

    load(page);
    const layout = fakeLayout();
    const opaque = windowOrigin(window);
    expect(answer(document, layout, opaque, { kind: 'detect' })).toEqual({ password: false, username: false, otp: false, target: null, blocked: true, code: { target: null, blocked: true } });
    expect(answer(document, layout, opaque, { kind: 'fill', origin: ORIGIN, username: 'a', password: 'b', allowTarget: null })).toBe('origin');
    expect(answer(document, layout, opaque, { kind: 'fill-code', origin: ORIGIN, code: '1', allowTarget: null })).toBe('origin');
    (document.querySelector('#p') as HTMLInputElement).value = 'x';
    expect(answer(document, layout, opaque, { kind: 'read', origin: ORIGIN })).toBeNull();
    expect((document.querySelector('#u') as HTMLInputElement).value).toBe('');
  });
});
