/** The popup shows what the app and the page say as text, exactly and without a chance to add markup (spec/14 BX-28). */
import { describe, expect, it } from 'vitest';
import type { PopupAnswer, PopupRequest, PopupState } from '../background/service';
import { fc, scaled } from '../test/property';
import { errorKey, groupCode, Popup } from './popup';
import { text } from './text';

// Text that would matter in HTML, in String.replace and in a template.
const nasty = fc.oneof(
  fc.string({ unit: 'binary', maxLength: 20 }),
  fc.array(fc.constantFrom('<img src=x>', '<b>', '</div>', '&amp;', '"', '$&', "$'", '$`', '$$', '$1', '{user}', '{count}', '{target}', 'a'), { minLength: 1, maxLength: 4 }).map((p) => p.join('')),
);
const host = fc.constantFrom('login.example.org', 'xn--pple-43d.com', '192.0.2.1');
const target = fc.oneof(fc.webUrl().map((u) => new URL(u).origin), fc.constantFrom('https://a$&b.example', "https://$'.example", 'https://$$.example'));
const state: fc.Arbitrary<PopupState> = fc
  .record({
    host,
    insecure: fc.boolean(),
    idn: fc.boolean(),
    form: fc.option(fc.record({ password: fc.boolean(), username: fc.boolean(), otp: fc.boolean(), target: fc.option(target, { nil: null }), blocked: fc.boolean(), code: fc.record({ target: fc.option(target, { nil: null }), blocked: fc.boolean() }) }), { nil: null }),
    candidates: fc.array(fc.record({ id: nasty, title: nasty, username: nasty, totp: fc.boolean() }), { maxLength: 4 }),
    pending: fc.option(fc.record({ host, username: nasty, existing: fc.option(nasty, { nil: null }) }), { nil: null }),
  })
  .map((s) => ({
    paired: true,
    status: 'ok',
    site: { origin: `https://${s.host}`, host: s.host, insecure: s.insecure, idn: s.idn },
    form: s.form,
    candidates: s.candidates,
    pending: s.pending === null ? null : { origin: `https://${s.pending.host}`, username: s.pending.username, existing: s.pending.existing },
    pairCode: null,
    passkeys: null,
  }));

const tags = ['DIV', 'B', 'SPAN', 'P', 'UL', 'LI', 'BUTTON', 'LABEL', 'INPUT', 'svg', 'path'];
const flush = () => new Promise((r) => setTimeout(r, 0));

async function show(s: PopupState): Promise<{ root: HTMLElement; calls: PopupRequest[] }> {
  const root = document.createElement('main');
  const calls: PopupRequest[] = [];
  const answer = (r: PopupRequest): Promise<PopupAnswer> => {
    calls.push(r);
    return Promise.resolve(r.kind === 'state' ? { ok: true, state: s } : { ok: true, result: 'filled' });
  };
  await new Popup(root, answer, () => undefined, { request: () => Promise.resolve(false), remove: () => Promise.resolve(false) }).load();
  return { root, calls };
}

describe('Popup (properties)', () => {
  it('shows titles, user names and origins verbatim, never as markup', async () => {
    await fc.assert(
      fc.asyncProperty(state, async (s) => {
        const { root } = await show(s);
        const rows = Array.from(root.querySelectorAll('li'));
        expect(rows.map((r) => [r.querySelector('.t')?.textContent, r.querySelector('.s')?.textContent])).toEqual(s.candidates.map((c) => [c.title, c.username]));
        expect(Array.from(root.querySelectorAll('*')).filter((e) => !tags.includes(e.tagName))).toEqual([]);
        const box = root.querySelector('.save');
        expect(box === null).toBe(s.pending === null);
        if (s.pending !== null) {
          expect(box?.querySelector('.muted')?.textContent).toBe(`Benutzer: ${s.pending.username === '' ? '(ohne Benutzername)' : s.pending.username}`);
        }
        const warning = Array.from(root.querySelectorAll('.msg')).map((e) => e.textContent);
        const foreign = s.form?.blocked === true ? null : (s.form?.target ?? null);
        const forCode = s.candidates.some((c) => c.totp) ? (s.form?.code.target ?? null) : null;
        expect(warning.filter((t) => t.startsWith('Achtung'))).toEqual([
          ...(foreign === null ? [] : [`Achtung: Das Formular sendet an ${foreign}.`]),
          ...(forCode === null ? [] : [`Achtung: Das Formular für den Code sendet an ${forCode}.`]),
        ]);
        expect(warning.includes(text['form.blocked'])).toBe(s.form?.blocked === true);
        expect(warning.includes(text['site.insecure'])).toBe(s.site?.insecure);
        expect(warning.includes(text['site.idn'])).toBe(s.site?.idn);
      }),
    );
  });

  it('confirms exactly the target it shows, and offers no fill for a blocked form', async () => {
    await fc.assert(
      fc.asyncProperty(state.filter((s) => s.candidates.length > 0), fc.nat(3), async (s, pick) => {
        const { root, calls } = await show(s);
        const i = pick % s.candidates.length;
        const fill = root.querySelectorAll('li')[i]!.querySelector('button')!;
        fill.click();
        await flush();
        const sent = calls.filter((c) => c.kind !== 'state');
        if (s.form?.blocked === true) {
          expect(fill.disabled).toBe(true);
          expect(sent).toEqual([]);
          return;
        }
        const allowTarget = s.form?.target ?? null;
        expect(sent).toEqual([{ kind: 'fill', id: s.candidates[i]!.id, allowTarget }]);
        expect(allowTarget === null || root.textContent.includes(`sendet an ${allowTarget}.`)).toBe(true);
      }),
      scaled(0.5),
    );
  });

  it('confirms the target of a code only with the button that says so', async () => {
    await fc.assert(
      fc.asyncProperty(state.filter((s) => s.candidates.some((c) => c.totp)), async (s) => {
        const { root, calls } = await show(s);
        const target = s.form?.code.target ?? null;
        const i = s.candidates.findIndex((c) => c.totp);
        const buttons = Array.from(root.querySelectorAll('li')[i]!.querySelectorAll('button')).slice(1);
        expect(buttons.map((b) => b.textContent)).toEqual(target === null ? ['Code'] : ['Code', 'Code trotzdem ausfüllen']);
        for (const b of buttons) {
          b.click();
        }
        await flush();
        const id = s.candidates[i]!.id;
        expect(calls.filter((c) => c.kind !== 'state')).toEqual([null, target].slice(0, buttons.length).map((allowTarget) => ({ kind: 'totp', id, allowTarget })));
      }),
      scaled(0.5),
    );
  });

  it('has a text for every reason and groups codes without changing them', () => {
    fc.assert(
      fc.property(fc.oneof(fc.string(), fc.constantFrom('constructor', '__proto__', 'toString', 'locked')), (e) => {
        expect(text[errorKey(e)]).toEqual(expect.any(String));
      }),
    );
    fc.assert(
      fc.property(fc.stringMatching(/^[0-9]{1,12}$/), (code) => {
        const [a = '', b = '', ...more] = groupCode(code).split(' ');
        expect(more).toEqual([]);
        expect(a + b).toBe(code);
        expect([0, 1]).toContain(a.length - b.length);
      }),
    );
  });
});
