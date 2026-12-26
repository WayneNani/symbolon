/**
 * Random pages for the form detection and filling (spec/14 BX-21, BX-22, BX-26, BX-27). The generator knows of every
 * field how it was built (visible or hidden in one of many ways) and of every form where it submits to, so the
 * properties compare with that knowledge and not with a second copy of the detection.
 */
import { beforeEach, describe, expect, it } from 'vitest';
import { fakeLayout, load } from '../test/layout';
import { fc, scaled } from '../test/property';
import { captured, detect, fill, fillCode } from './forms';
import { answer } from './handler';

const ORIGIN = 'https://login.example.org'; // the document URL of vite.config.ts
const USER = 'sentinel-user';
const PASS = 'sentinel-password';
const CODE = '482913';

/** Ways to hide a field from the user; [attributes of the input, attributes of its wrapper, element that follows]. */
const hiding = {
  none: ['', '', ''],
  type: ['type="hidden"', '', ''],
  disabled: ['disabled', '', ''],
  readonly: ['readonly', '', ''],
  display: ['style="display:none"', '', ''],
  visibility: ['style="visibility:hidden"', '', ''],
  opacity: ['style="opacity:0"', '', ''],
  faint: ['style="opacity:0.05"', '', ''],
  attribute: ['hidden', '', ''],
  inert: ['', 'inert', ''],
  parentHidden: ['', 'hidden', ''],
  parentDisplay: ['', 'style="display:none"', ''],
  parentOpacity: ['', 'style="opacity:0"', ''],
  parentVisibility: ['', 'style="visibility:hidden"', ''],
  tiny: ['', '', ''],
  thin: ['', '', ''],
  left: ['', '', ''],
  above: ['', '', ''],
  right: ['', '', ''],
  below: ['', '', ''],
  covered: ['', '', 'cover'],
} as const;
type Hiding = keyof typeof hiding;

interface FieldSpec {
  type: string | null;
  autocomplete: string | null;
  name: string;
  hide: Hiding;
}

/** Where a submitter sends the form to, as the page writes it, and what that is. */
const targets = {
  none: [null, 'same'],
  empty: ['', 'same'],
  blank: ['  ', 'same'],
  path: ['/login', 'same'],
  relative: ['../x?next=https://a.example/', 'same'],
  absolute: ['https://login.example.org/x', 'same'],
  defaultPort: ['https://login.example.org:443/x', 'same'],
  protocolRelative: ['//a.example/x', 'https://a.example'],
  a: ['https://a.example/x', 'https://a.example'],
  aAgain: ['https://user@a.example/other', 'https://a.example'],
  b: ['https://b.example/', 'https://b.example'],
  port: ['https://login.example.org:8443/', 'https://login.example.org:8443'],
  suffix: ['https://login.example.org.evil.example/', 'https://login.example.org.evil.example'],
  parent: ['https://example.org/', 'https://example.org'],
  http: ['http://login.example.org/', 'blocked'],
  httpOther: ['HTTP://a.example/', 'blocked'],
  script: ['javascript' + ':void 0', 'blocked'],
  scriptCase: [' JavaScript' + ':void 0', 'blocked'],
  data: ['data:text/html,x', 'blocked'],
  mail: ['mailto:a@a.example', 'blocked'],
  app: ['a-example:login', 'blocked'],
  broken: ['https://[::1', 'blocked'],
} as const;
type Target = keyof typeof targets;

interface FormSpec {
  /** null: the fields are in no form. */
  action: Target | null;
  fields: FieldSpec[];
  /** Submitters with a formaction, inside the form or outside of it (form attribute). */
  submitters: { target: Target; tag: 'button' | 'input' | 'image'; outside: boolean }[];
}

const field: fc.Arbitrary<FieldSpec> = fc.record({
  type: fc.option(fc.constantFrom('text', 'password', 'password', 'email', 'tel', 'TEXT', 'search', 'number', 'checkbox', 'submit'), { nil: null, freq: 6 }),
  autocomplete: fc.option(fc.constantFrom('username', 'email', 'current-password', 'new-password', 'one-time-code', 'off'), { nil: null, freq: 1 }),
  name: fc.constantFrom('', 'user', 'login', 'otp', 'token', 'q', 'zip'),
  hide: fc.oneof({ weight: 2, arbitrary: fc.constant<Hiding>('none') }, { weight: 1, arbitrary: fc.constantFrom(...(Object.keys(hiding) as Hiding[])) }),
});
const target = fc.constantFrom(...(Object.keys(targets) as Target[]));
const sameOrigin = (Object.keys(targets) as Target[]).filter((t) => targets[t][1] === 'same');
const formSpec: fc.Arbitrary<FormSpec> = fc.record({
  action: fc.oneof(fc.constant(null), fc.constantFrom(...sameOrigin), target),
  fields: fc.array(field, { minLength: 1, maxLength: 5 }),
  submitters: fc.oneof(
    { weight: 2, arbitrary: fc.constant<FormSpec['submitters']>([]) },
    { weight: 1, arbitrary: fc.array(fc.record({ target, tag: fc.constantFrom('button', 'input', 'image'), outside: fc.boolean() }), { maxLength: 3 }) },
  ),
});
const pageSpec = fc.array(formSpec, { minLength: 1, maxLength: 3 });

function rect(hide: Hiding, row: number): string {
  const y = 40 * row;
  switch (hide) {
    case 'tiny':
      return `10 ${String(y)} 1 1`;
    case 'thin':
      return `10 ${String(y)} 100 3`;
    case 'left':
      return `-500 ${String(y)} 100 20`;
    case 'above':
      return '10 -900 100 20';
    case 'right':
      return `1000 ${String(y)} 100 20`;
    case 'below':
      return '10 2000 100 20';
    default:
      return `10 ${String(y)} 100 20`;
  }
}

function render(page: FormSpec[]): string {
  let row = 0;
  return page
    .map((f, i) => {
      const fields = f.fields
        .map((x) => {
          row++;
          const [own, wrapper, after] = hiding[x.hide];
          const type = x.type === null || x.hide === 'type' ? '' : `type="${x.type}"`;
          const autocomplete = x.autocomplete === null ? '' : `autocomplete="${x.autocomplete}"`;
          const box = rect(x.hide, row);
          const cover = after === '' ? '' : `<div data-rect="${box}" data-z="1"></div>`;
          return `<div ${wrapper}><input id="f${String(row)}" name="${x.name}" ${type} ${autocomplete} ${own} data-hide="${x.hide}" data-rect="${box}"></div>${cover}`;
        })
        .join('');
      if (f.action === null) {
        return fields;
      }
      const raw = targets[f.action][0];
      const buttons = f.submitters.map((s) => {
        const attrs = `form="form${String(i)}" formaction="${targets[s.target][0] ?? ''}"`;
        return { outside: s.outside, html: s.tag === 'button' ? `<button ${attrs}>x</button>` : `<input type="${s.tag === 'image' ? 'image' : 'submit'}" ${attrs}>` };
      });
      const pick = (outside: boolean) => buttons.filter((b) => b.outside === outside).map((b) => b.html).join('');
      return `<form id="form${String(i)}" ${raw === null ? '' : `action="${raw}"`}>${fields}${pick(false)}</form>${pick(true)}`;
    })
    .join('');
}

const all = () => Array.from(document.querySelectorAll('input'));
const values = () => all().map((el) => el.value);
const changed = (before: string[]) => all().filter((el, i) => el.value !== before[i]);
const hidden = (el: HTMLInputElement) => el.getAttribute('data-hide') !== 'none';

/** Where the form of a field sends to, from the specification: 'blocked', or the foreign origins. */
function sends(page: FormSpec[], el: HTMLInputElement | undefined): 'blocked' | string[] {
  const f = el?.form ? page[Number(el.form.id.slice(4))] : undefined;
  if (f === undefined || f.action === null) {
    return [];
  }
  const where = [f.action, ...f.submitters.map((s) => s.target)].map((t) => targets[t][1]);
  const foreign = [...new Set(where.filter((w) => w !== 'same'))];
  return foreign.includes('blocked') || foreign.length > 1 ? 'blocked' : foreign;
}

beforeEach(() => {
  load('');
});

describe('fill (properties)', () => {
  it('writes only into fields the user can see, the password only into one password field', () => {
    let filled = 0;
    fc.assert(
      fc.property(pageSpec, fc.option(fc.constantFrom('https://a.example', 'https://b.example'), { nil: null }), (page, allow) => {
        load(render(page));
        const before = values();
        const result = fill(document, fakeLayout(), ORIGIN, ORIGIN, { username: USER, password: PASS }, allow);
        const touched = changed(before);
        if (result !== 'filled') {
          expect(touched).toEqual([]);
          return;
        }
        filled++;
        expect(touched.filter(hidden)).toEqual([]);
        const withPassword = all().filter((el) => el.value.includes(PASS));
        expect(withPassword.length).toBeLessThanOrEqual(1);
        expect(withPassword.every((el) => el.type === 'password')).toBe(true);
        expect(all().filter((el) => el.value === USER).length).toBeLessThanOrEqual(1);
        // Everything it wrote goes to this origin or to the one target the user confirmed.
        for (const el of touched) {
          const where = sends(page, el);
          expect(where === 'blocked' ? where : where.filter((w) => w !== allow)).toEqual([]);
        }
      }),
      scaled(3),
    );
    expect(filled).toBeGreaterThan(0);
  });

  it('fills the visible password field of a plain login form and nothing in the others', () => {
    // A form that must be filled: otherwise "never fills" would satisfy the property above.
    fc.assert(
      fc.property(fc.constantFrom(...sameOrigin), fc.constantFrom('username', 'email', null), fc.array(field.filter((f) => f.hide !== 'none'), { maxLength: 3 }), (action, autocomplete, decoys) => {
        const visible: FieldSpec[] = [{ type: 'text', autocomplete, name: 'user', hide: 'none' }, { type: 'password', autocomplete: null, name: 'pw', hide: 'none' }];
        load(render([{ action, fields: [...decoys, ...visible, ...decoys], submitters: [] }]));
        expect(fill(document, fakeLayout(), ORIGIN, ORIGIN, { username: USER, password: PASS }, null)).toBe('filled');
        const [user, password] = all().filter((el) => !hidden(el));
        expect(user?.value).toBe(USER);
        expect(password?.value).toBe(PASS);
      }),
    );
  });

  it('names the foreign target or blocks, and needs exactly that target confirmed', () => {
    const login: FieldSpec[] = [{ type: 'text', autocomplete: 'username', name: 'u', hide: 'none' }, { type: 'password', autocomplete: null, name: 'p', hide: 'none' }];
    fc.assert(
      fc.property(formSpec.filter((f) => f.action !== null), fc.webUrl(), (f, other) => {
        const page = [{ ...f, fields: login }];
        load(render(page));
        const where = sends(page, all()[0]);
        const d = detect(document, fakeLayout());
        expect({ blocked: d.blocked, target: d.target }).toEqual(where === 'blocked' ? { blocked: true, target: null } : { blocked: false, target: where[0] ?? null });
        const login1 = { username: USER, password: PASS };
        const before = values();
        for (const allow of [null, other, `${d.target ?? ''}/`, ORIGIN]) {
          if (where === 'blocked' || where.length > 0) {
            expect(fill(document, fakeLayout(), ORIGIN, ORIGIN, login1, allow)).toBe(where === 'blocked' ? 'blocked' : 'target');
            expect(changed(before)).toEqual([]);
          }
        }
        if (where !== 'blocked') {
          expect(fill(document, fakeLayout(), ORIGIN, ORIGIN, login1, where[0] ?? null)).toBe('filled');
        }
      }),
      scaled(2),
    );
  });

  it('changes nothing on a page of another origin', () => {
    const near = fc.constantFrom('http://login.example.org', 'https://login.example.org:8443', 'https://example.org', 'https://login.example.org.evil.example',
      'https://xlogin.example.org', 'https://LOGIN.example.org', 'https://login.example.org/', 'null', '');
    fc.assert(
      fc.property(pageSpec, fc.oneof(near, fc.webUrl(), fc.string()), fc.boolean(), (page, other, swap) => {
        load(render(page));
        const layout = fakeLayout();
        const [now, matched] = swap ? [other, ORIGIN] : [ORIGIN, other];
        const events: Event[] = [];
        const listen = (e: Event) => events.push(e);
        document.addEventListener('input', listen);
        document.addEventListener('change', listen);
        const before = values();
        expect(fill(document, layout, now, matched, { username: USER, password: PASS }, null)).toBe('origin');
        expect(fillCode(document, layout, now, matched, CODE, null)).toBe('origin');
        expect(answer(document, layout, now, { kind: 'read', origin: matched })).toBeNull();
        expect(answer(document, layout, null, { kind: 'fill', origin: matched, username: USER, password: PASS, allowTarget: null })).toBe('origin');
        document.removeEventListener('input', listen);
        document.removeEventListener('change', listen);
        expect(changed(before)).toEqual([]);
        expect(events).toEqual([]);
      }),
    );
  });
});

describe('fillCode (properties)', () => {
  it('writes the code into at most one visible field, never into a password field, and only where the user said', () => {
    const seen = new Map<string, number>();
    fc.assert(
      fc.property(pageSpec, fc.nat(14), fc.option(fc.constantFrom('https://a.example', 'https://b.example'), { nil: null }), (page, focus, allow) => {
        load(render(page));
        const before = values();
        all()[focus]?.focus();
        const d = detect(document, fakeLayout());
        const result = fillCode(document, fakeLayout(), ORIGIN, ORIGIN, CODE, allow);
        const touched = changed(before);
        expect(touched).toEqual(result === 'filled' ? [d.otp] : []);
        expect(touched.filter((el) => hidden(el) || el.type === 'password')).toEqual([]);
        // The result follows from where the form of that one field sends to; the popup is told the same.
        const where = sends(page, d.otp ?? undefined);
        expect(d.code).toEqual(where === 'blocked' ? { target: null, blocked: true } : { target: where[0] ?? null, blocked: false });
        const want = d.otp === null ? 'no-field' : where === 'blocked' ? 'blocked' : where.length > 0 && where[0] !== allow ? 'target' : 'filled';
        expect(result).toBe(want);
        const by = d.otp !== null && d.otp === document.activeElement ? 'focused' : 'found';
        seen.set(`${by} ${want}`, (seen.get(`${by} ${want}`) ?? 0) + 1);
      }),
      scaled(6),
    );
    // Every outcome has to occur, for the focused field as well.
    for (const by of ['focused', 'found']) {
      expect([...seen.keys()]).toEqual(expect.arrayContaining([`${by} filled`, `${by} target`, `${by} blocked`]));
    }
  });
});

describe('captured (properties)', () => {
  it('reports a password only from the submitted form, a visible one if there is one', () => {
    fc.assert(
      fc.property(pageSpec, fc.nat(2), (page, pick) => {
        load(render(page));
        all().forEach((el, i) => {
          if (el.type !== 'checkbox' && el.type !== 'number') {
            el.value = `v${String(i)}`;
          }
        });
        const form = document.querySelectorAll('form')[pick];
        if (form === undefined) {
          return;
        }
        const own = all().filter((el) => el.form === form && el.closest('form') === form);
        const passwords = own.filter((el) => el.type === 'password');
        const got = captured(form, fakeLayout());
        expect(got === null).toBe(passwords.length === 0);
        if (got !== null) {
          const source = passwords.filter((el) => el.value === got.password);
          expect(source.length).toBe(1);
          expect(hidden(source[0]!)).toBe(passwords.every(hidden));
          expect(got.username === '' || own.some((el) => el.value === got.username && el.type !== 'password')).toBe(true);
        }
      }),
      scaled(2),
    );
  });
});
