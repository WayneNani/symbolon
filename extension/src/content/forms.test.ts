import { describe, expect, it, vi } from 'vitest';
import { fakeLayout, load } from '../test/layout';
import { captured, detect, fill, fillCode, fillable, liveLayout, setValue } from './forms';

const pages = import.meta.glob('./corpus/*.html', { query: '?raw', import: 'default', eager: true });
const ORIGIN = 'https://login.example.org';

interface Expect {
  password: string | null;
  username: string | null;
  target: string | null;
  blocked: boolean;
  otp: string | null;
  /** The target of the form of the code field; left out: the page itself. */
  code?: { target: string | null; blocked: boolean };
}

function expected(): Expect {
  const meta = document.querySelector('meta[name="expect"]');
  return JSON.parse(meta?.getAttribute('content') ?? '{}') as Expect;
}

const id = (el: Element | null) => (el === null ? null : `#${el.id}`);
const input = (sel: string) => document.querySelector<HTMLInputElement>(sel)!;

describe('corpus', () => {
  it('has the pages of the tricky cases', () => {
    expect(Object.keys(pages).length).toBeGreaterThanOrEqual(20);
  });

  it.each(Object.entries(pages))('%s', (_, html) => {
    load(html);
    const want = expected();
    const layout = fakeLayout();
    const d = detect(document, layout);
    const code = want.code ?? { target: null, blocked: false };
    expect({ password: id(d.password), username: id(d.username), target: d.target, blocked: d.blocked, otp: id(d.otp), code: d.code }).toEqual({ ...want, code });

    const result = fill(document, layout, ORIGIN, ORIGIN, { username: 'alice', password: 'pw' }, null);
    const fields = want.password !== null || want.username !== null;
    if (want.blocked) {
      expect(result).toBe('blocked');
    } else if (want.target !== null) {
      expect(result).toBe('target');
      expect(fill(document, layout, ORIGIN, ORIGIN, { username: 'alice', password: 'pw' }, 'https://other.example')).toBe('target');
      expect(fill(document, layout, ORIGIN, ORIGIN, { username: 'alice', password: 'pw' }, want.target)).toBe('filled');
    } else {
      expect(result).toBe(fields ? 'filled' : 'no-field');
    }
    // Nothing is ever written into a field that is not the detected one.
    for (const el of Array.from(document.querySelectorAll('input'))) {
      const own = [want.password, want.username].includes(`#${el.id}`);
      if (!own) {
        expect(el.value).toBe('');
      }
    }

    // The code goes into its field under the same rules (BX-22), and nowhere else.
    load(html);
    const put = (allow: string | null) => fillCode(document, layout, ORIGIN, ORIGIN, '123456', allow);
    const codes = () => Array.from(document.querySelectorAll('input')).filter((el) => el.value === '123456').map((el) => id(el));
    if (want.otp === null) {
      expect(put(null)).toBe('no-field');
    } else if (code.blocked) {
      expect([put(null), put('https://verify.example.net'), put('https://other.example')]).toEqual(['blocked', 'blocked', 'blocked']);
    } else if (code.target !== null) {
      expect([put(null), put(ORIGIN), put('https://other.example')]).toEqual(['target', 'target', 'target']);
      expect(codes()).toEqual([]);
      expect(put(code.target)).toBe('filled');
    } else {
      expect(put(null)).toBe('filled');
    }
    expect(codes()).toEqual(want.otp === null || code.blocked ? [] : [want.otp]);
  });
});

describe('fill', () => {
  it('fills a form that no longer names the foreign target the user confirmed', () => {
    load(pages['./corpus/simple.html']!);
    expect(fill(document, fakeLayout(), ORIGIN, ORIGIN, { username: 'alice', password: 'pw' }, 'https://other.example')).toBe('filled');
  });

  it('writes through the setter with input and change events and skips an empty user name', () => {
    load(pages['./corpus/simple.html']!);
    const seen: string[] = [];
    document.addEventListener('input', (e) => seen.push(`input:${(e.target as HTMLInputElement).id}`));
    document.addEventListener('change', (e) => seen.push(`change:${(e.target as HTMLInputElement).id}`));
    expect(fill(document, fakeLayout(), ORIGIN, ORIGIN, { username: '', password: 'pw' }, null)).toBe('filled');
    expect(input('#u').value).toBe('');
    expect(input('#p').value).toBe('pw');
    expect(seen).toEqual(['input:p', 'change:p']);
  });

  it('refuses a page whose origin is not the matched one', () => {
    load(pages['./corpus/simple.html']!);
    expect(fill(document, fakeLayout(), 'https://login.example.org.evil.example', ORIGIN, { username: 'a', password: 'b' }, null)).toBe('origin');
    expect(input('#p').value).toBe('');
  });

  it('fills a one-time code into the code field or the focused field', () => {
    load(pages['./corpus/otp.html']!);
    const layout = fakeLayout();
    expect(fillCode(document, layout, ORIGIN, ORIGIN, '123456', null)).toBe('filled');
    expect(input('#otp').value).toBe('123456');
    expect(fillCode(document, layout, 'https://x.example', ORIGIN, '1', null)).toBe('origin');
    load(pages['./corpus/no-form.html']!);
    expect(fillCode(document, layout, ORIGIN, ORIGIN, '1', null)).toBe('no-field');
    input('#after').focus();
    expect(fillCode(document, layout, ORIGIN, ORIGIN, '654321', null)).toBe('filled');
    expect(input('#after').value).toBe('654321');
    input('#p').focus();
    input('#after').value = '';
    expect(fillCode(document, layout, ORIGIN, ORIGIN, '1', null)).toBe('no-field');
  });

  it('checks the form of the field the code goes into, also the focused one (BX-22)', () => {
    const form = (n: string, action: string, more = '') => `<form action="${action}"><input id="${n}" data-rect="0 ${n === 'a' ? '0' : '40'} 100 20">${more}</form>`;
    const put = (allow: string | null) => fillCode(document, fakeLayout(), ORIGIN, ORIGIN, '123456', allow);
    load(form('a', '/same') + form('b', 'https://b.example/x'));
    input('#b').focus();
    expect(detect(document, fakeLayout())).toMatchObject({ otp: input('#b'), target: null, blocked: false, code: { target: 'https://b.example', blocked: false } });
    expect([put(null), put('https://a.example')]).toEqual(['target', 'target']);
    expect(input('#b').value).toBe('');
    expect(put('https://b.example')).toBe('filled');
    expect([input('#a').value, input('#b').value]).toEqual(['', '123456']);
    // The other form of the page does not count for a field that is not in it.
    input('#a').focus();
    expect(put(null)).toBe('filled');
    expect(input('#a').value).toBe('123456');
    for (const [action, more] of [['http://login.example.org/', ''], ['https://b.example/', '<button formaction="https://c.example/">x</button>']] as const) {
      load(form('b', action, more));
      input('#b').focus();
      expect([put(null), put('https://b.example')]).toEqual(['blocked', 'blocked']);
      expect(input('#b').value).toBe('');
    }
    // A marked field comes before the focused one, with its own target.
    load(form('b', 'https://b.example/x') + '<form><input id="otp" autocomplete="one-time-code" data-rect="0 80 100 20"></form>');
    input('#b').focus();
    expect(put(null)).toBe('filled');
    expect([input('#b').value, input('#otp').value]).toEqual(['', '123456']);
  });

  it('captures what a form sends: the last visible password and its user name', () => {
    load(pages['./corpus/signup.html']!);
    const layout = fakeLayout();
    const form = document.querySelector('form')!;
    expect(captured(form, layout)).toBeNull();
    setValue(input('#u'), 'new@example.org');
    setValue(input('#p1'), 'n3w');
    setValue(input('#p2'), 'n3w');
    expect(captured(form, layout)).toEqual({ username: 'new@example.org', password: 'n3w' });
    // A form whose password fields are all hidden still reports what it sends.
    load('<form><input id="h" type="password" style="display:none"></form>');
    setValue(input('#h'), 'x');
    expect(captured(document.querySelector('form')!, fakeLayout())).toEqual({ username: '', password: 'x' });
  });

  it('refuses a form target that does not parse', () => {
    load('<form action="https://[::1"><input id="p" type="password" data-rect="0 0 100 20"></form>');
    expect(detect(document, fakeLayout()).blocked).toBe(true);
  });

  it('checks the forms of both fields (BX-22)', () => {
    const user = (action: string) => `<form action="${action}"><input id="u" data-rect="0 0 100 20"></form><input id="p" type="password" data-rect="0 30 100 20">`;
    load(user('https://a.example/'));
    expect(detect(document, fakeLayout())).toMatchObject({ target: 'https://a.example', blocked: false });
    load(user('/same'));
    expect(detect(document, fakeLayout())).toMatchObject({ target: null, blocked: false });
    load(user('http://login.example.org/'));
    expect(detect(document, fakeLayout()).blocked).toBe(true);
  });

  it('fills only fields a user can see: not hidden by type, style or an edge of the page (BX-21)', () => {
    const fills = (html: string, layout = fakeLayout()): boolean => {
      load(html);
      return fillable(input('#x'), layout);
    };
    expect(fills('<input id="x" data-rect="0 0 100 20">')).toBe(true);
    expect(fills('<input id="x" type="hidden" data-rect="0 0 100 20">')).toBe(false);
    // hidden counts even if the page's own style shows such elements.
    const shown = { ...fakeLayout(), style: () => ({ display: 'block', visibility: 'visible', opacity: '1', contentVisibility: 'visible' }) };
    expect(fills('<input id="x" data-rect="0 0 100 20">', shown)).toBe(true);
    expect(fills('<input id="x" type="hidden" data-rect="0 0 100 20">', shown)).toBe(false);
    expect(fills('<div hidden><input id="x" data-rect="0 0 100 20"></div>', shown)).toBe(false);
    expect(fills('<div style="opacity: 0.09"><input id="x" data-rect="0 0 100 20"></div>')).toBe(false);
    expect(fills('<div style="opacity: 0.1"><input id="x" data-rect="0 0 100 20"></div>')).toBe(true);
    // Four pixels are the smallest box; a box that only touches the edge of the page is outside.
    expect(fills('<input id="x" data-rect="0 0 4 4">')).toBe(true);
    expect(fills('<input id="x" data-rect="-100 0 100 20">', { ...fakeLayout(), hit: () => input('#x') })).toBe(false);
    expect(fills('<input id="x" data-rect="0 -20 100 20">', { ...fakeLayout(), hit: () => input('#x') })).toBe(false);
    // content-visibility: hidden of an ancestor (jsdom does not know the property).
    const style = (el: Element) => ({ ...fakeLayout().style(el), contentVisibility: el.id === 'box' ? 'hidden' : 'visible' });
    expect(fills('<div id="box"><input id="x" data-rect="0 0 100 20"></div>', { ...fakeLayout(), style })).toBe(false);
    const get = vi.spyOn(CSSStyleDeclaration.prototype, 'getPropertyValue').mockImplementation((name) => (name === 'content-visibility' ? 'hidden' : ''));
    expect(liveLayout(window).style(input('#x')).contentVisibility).toBe('hidden');
    get.mockRestore();
  });

  it('takes the user name from the form of the password and never fills another form', () => {
    load(`<form><input id="news" autocomplete="email" data-rect="0 0 100 20"></form>
      <form><input id="u" type="tel" data-rect="0 30 100 20"><input id="p" type="password" data-rect="0 60 100 20"></form>`);
    expect(id(detect(document, fakeLayout()).username)).toBe('#u');
    load('<form><input id="mail" autocomplete="email" data-rect="0 0 100 20"><input id="u" data-rect="0 30 100 20"><input id="p" type="password" data-rect="0 60 100 20"></form>');
    expect(id(detect(document, fakeLayout()).username)).toBe('#mail');
    // A check box before the password is no user name.
    load('<form><input id="u" data-rect="0 0 100 20"><input id="c" type="checkbox" data-rect="0 30 20 20"><input id="p" type="password" data-rect="0 60 100 20"></form>');
    expect(id(detect(document, fakeLayout()).username)).toBe('#u');
  });

  it('prefers the marked code field and takes no e-mail field for one', () => {
    load('<input id="token" data-rect="0 0 100 20"><input id="x" autocomplete="one-time-code" data-rect="0 30 100 20">');
    expect(id(detect(document, fakeLayout()).otp)).toBe('#x');
    load('<input id="code-mail" type="email" data-rect="0 0 100 20"><input id="onetime" data-rect="0 30 100 20">');
    expect(id(detect(document, fakeLayout()).otp)).toBe('#onetime');
  });

  it('takes an empty action as the page itself, also with a foreign base', () => {
    const base = document.createElement('base');
    base.href = 'https://other.example/';
    document.head.append(base);
    for (const action of ['', 'action=""', 'action="  "', 'action=""><button formaction></button']) {
      load(`<form ${action}><input id="p" type="password" data-rect="0 0 100 20"></form>`);
      expect(detect(document, fakeLayout())).toMatchObject({ target: null, blocked: false });
    }
    load('<form action="login"><input id="p" type="password" data-rect="0 0 100 20"></form>');
    expect(detect(document, fakeLayout()).target).toBe('https://other.example');
    base.remove();
  });

  it('asks for a foreign http target on an http page instead of blocking it', () => {
    const doc = document.implementation.createHTMLDocument();
    doc.body.innerHTML = '<form action="http://other.example/"><input type="password" data-rect="0 0 100 20"></form>';
    Object.defineProperty(doc, 'URL', { value: 'http://intranet.example/' });
    expect(detect(doc, fakeLayout(doc))).toMatchObject({ target: 'http://other.example', blocked: false });
  });

  it('never takes a password for the user name of a submit', () => {
    load('<form><input id="a" type="password" autocomplete="username" data-rect="0 0 100 20"><input id="p" type="password" data-rect="0 30 100 20"></form>');
    setValue(input('#a'), 'old');
    setValue(input('#p'), 'new');
    expect(captured(document.querySelector('form')!, fakeLayout())).toEqual({ username: '', password: 'new' });
  });

  it('uses the real layout functions of a window', () => {
    load('<input id="x" type="text">');
    const live = liveLayout(window);
    const el = input('#x');
    vi.spyOn(el, 'getBoundingClientRect').mockReturnValue({ x: 1, y: 2, width: 30, height: 10 } as DOMRect);
    document.elementFromPoint = () => el;
    expect(live.rect(el)).toMatchObject({ width: 30 });
    expect(live.hit(5, 5)).toBe(el);
    expect(live.style(el).display).toBe('inline-block');
    expect(live.viewport().width).toBeGreaterThanOrEqual(0);
    expect(fillable(el, { ...live, viewport: () => ({ width: 100, height: 100 }) })).toBe(true);
    const outer = document.createElement('input');
    expect(fillable(outer, live)).toBe(false);
  });
});
