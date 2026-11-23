import { describe, expect, it, vi } from 'vitest';
import { fakeLayout, load } from '../test/layout';
import { answer, watchSubmits } from './handler';

const ORIGIN = 'https://login.example.org';
const page = `<form action="/s"><input id="u" data-rect="0 0 100 20"><input id="p" type="password" data-rect="0 30 100 20"></form>`;

describe('content handler', () => {
  it('detects without values, fills, reads only on its own origin', () => {
    load(page);
    const layout = fakeLayout();
    expect(answer(document, layout, ORIGIN, { kind: 'detect' })).toEqual({ password: true, username: true, otp: false, target: null, blocked: false });
    expect(answer(document, layout, ORIGIN, { kind: 'read', origin: ORIGIN })).toBeNull();
    expect(answer(document, layout, ORIGIN, { kind: 'fill', origin: ORIGIN, username: 'a', password: 'b', allowTarget: null })).toBe('filled');
    expect(answer(document, layout, ORIGIN, { kind: 'read', origin: ORIGIN })).toEqual({ username: 'a', password: 'b' });
    expect(answer(document, layout, ORIGIN, { kind: 'read', origin: 'https://other.example' })).toBeNull();
    expect(answer(document, layout, ORIGIN, { kind: 'fill-code', origin: ORIGIN, code: '1' })).toBe('no-field');
    load('<input id="p" type="password" data-rect="0 0 100 20">');
    (document.querySelector('#p') as HTMLInputElement).value = 'x';
    expect(answer(document, fakeLayout(), ORIGIN, { kind: 'read', origin: ORIGIN })).toEqual({ username: '', password: 'x' });
  });

  it('reports submits with a password and nothing else', () => {
    load(page);
    const report = vi.fn();
    watchSubmits(document, fakeLayout(), report);
    const form = document.querySelector('form')!;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    expect(report).not.toHaveBeenCalled();
    (document.querySelector('#u') as HTMLInputElement).value = 'alice';
    (document.querySelector('#p') as HTMLInputElement).value = 'secret';
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    expect(report).toHaveBeenCalledWith({ username: 'alice', password: 'secret' });
    document.dispatchEvent(new Event('submit'));
    expect(report).toHaveBeenCalledTimes(1);
  });
});
