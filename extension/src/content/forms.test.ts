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
    expect({ password: id(d.password), username: id(d.username), target: d.target, blocked: d.blocked, otp: id(d.otp) }).toEqual(want);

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
  });
});

describe('fill', () => {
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
    expect(fillCode(document, layout, ORIGIN, ORIGIN, '123456')).toBe('filled');
    expect(input('#otp').value).toBe('123456');
    expect(fillCode(document, layout, 'https://x.example', ORIGIN, '1')).toBe('origin');
    load(pages['./corpus/no-form.html']!);
    expect(fillCode(document, layout, ORIGIN, ORIGIN, '1')).toBe('no-field');
    input('#after').focus();
    expect(fillCode(document, layout, ORIGIN, ORIGIN, '654321')).toBe('filled');
    expect(input('#after').value).toBe('654321');
    input('#p').focus();
    input('#after').value = '';
    expect(fillCode(document, layout, ORIGIN, ORIGIN, '1')).toBe('no-field');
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
