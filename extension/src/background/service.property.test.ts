/**
 * Random sequences of popup actions, page changes and submits against the background (spec/14 BX-23, BX-26, BX-27),
 * compared with a small model: which login waits per tab, and which origin the user is looking at.
 */
import { describe, expect, it } from 'vitest';
import { fc, scaled } from '../test/property';
import { World } from '../test/world';

interface Pending {
  origin: string;
  username: string;
  password: string;
  at: number;
}

const urls = ['https://login.example.org/signin', 'https://login.example.org.evil.example/', 'http://login.example.org/', 'https://login.example.org:8443/x', 'about:blank'];
const minutes = 60_000;
const word = fc.constantFrom('alice', 'bob', '');
const secret = fc.constantFrom('pw-1', 'pw-2', 'pw-3', '');
const wait = fc.record({ do: fc.constant('wait' as const), ms: fc.constantFrom(1000, 2 * minutes, 5 * minutes, 5 * minutes + 1) });
const step = fc.oneof(
  fc.record({ do: fc.constant('open' as const), tab: fc.constantFrom(7, 8), url: fc.constantFrom(...urls) }),
  // The page changes after the popup read the tab (the content script sees another origin than the browser said).
  fc.record({ do: fc.constant('page' as const), url: fc.constantFrom(...urls) }),
  fc.record({ do: fc.constant('submit' as const), tab: fc.constantFrom(7, 8), frame: fc.constantFrom(0, 0, 0, 3, -1), url: fc.constantFrom(...urls), username: word, password: secret }),
  wait,
  fc.record({ do: fc.constant('popup' as const), kind: fc.constantFrom('state', 'fill', 'fill', 'totp', 'capture', 'save', 'update', 'dismiss') }),
);

type Step = typeof step extends fc.Arbitrary<infer T> ? T : never;
/** Single steps, and runs that random steps rarely give: a submit that is saved after a while. */
const steps = fc
  .array(
    fc.oneof(
      { weight: 4, arbitrary: step.map((s): Step[] => [s]) },
      { weight: 1, arbitrary: fc.tuple(fc.constantFrom(...urls), word, secret, wait, fc.constantFrom('state' as const, 'save' as const, 'update' as const)).map(([url, username, password, w, kind]): Step[] => [
        { do: 'open', tab: 7, url }, { do: 'submit', tab: 7, frame: 0, url, username, password }, w, { do: 'popup', kind }]) },
    ),
    { minLength: 1, maxLength: 10 },
  )
  .map((s) => s.flat());

const originOf = (url: string) => (url.startsWith('http') ? new URL(url).origin : null);

describe('Background (properties)', () => {
  it('asks the app only for the origin the user sees and writes only what waits for this tab', async () => {
    const done = { fill: 0, save: 0 };
    await fc.assert(
      fc.asyncProperty(steps, async (plan) => {
        const w = new World();
        await w.pair();
        const waiting = new Map<number, Pending>();
        const filled = new Map<number, { password: string; at: number }>();
        const keep = (tab: number, p: Pending) => {
          const f = filled.get(tab);
          if (p.password !== '' && !(f?.password === p.password && w.now - f.at < 2 * minutes)) {
            waiting.set(tab, p);
          }
        };
        const input = (id: string) => document.querySelector<HTMLInputElement>(id)?.value ?? '';
        for (const s of plan) {
          const before = w.app.requests.length;
          const tab = w.tab!;
          const seen = originOf(tab.url!);
          const p = waiting.get(tab.id);
          const live = p !== undefined && w.now - p.at <= 5 * minutes ? p : undefined;
          switch (s.do) {
            case 'open':
              w.tab = { id: s.tab, url: s.url };
              w.pageOrigin = originOf(s.url) ?? 'null';
              break;
            case 'page':
              w.pageOrigin = originOf(s.url) ?? 'null';
              break;
            case 'wait':
              w.now += s.ms;
              break;
            case 'submit': {
              await w.bg.captured(s.tab, s.frame, s.url, { kind: 'captured', username: s.username, password: s.password });
              const origin = originOf(s.url);
              if (s.frame === 0 && origin !== null) {
                keep(s.tab, { origin, username: s.username, password: s.password, at: w.now });
              }
              break;
            }
            case 'popup': {
              const values = [input('#u'), input('#p'), input('#otp')];
              const r = await w.bg.popup(s.kind === 'fill' ? { kind: 'fill', id: 'v:1', allowTarget: null } : s.kind === 'totp' ? { kind: 'totp', id: 'v:1', allowTarget: null } : s.kind === 'update' ? { kind: 'update', id: 'v:1' } : s.kind === 'save' ? { kind: 'save', title: '' } : { kind: s.kind });
              const sent = w.app.requests.slice(before);
              if (s.kind === 'state') {
                // Without a web origin only the status, which names no page.
                expect(sent).toEqual(seen === null ? [{ op: 'status' }] : (live === undefined ? [seen] : [seen, live.origin]).map((origin) => ({ op: 'candidates', origin })));
                expect(r.ok && r.state?.pending).toEqual(seen === null || live === undefined ? null : { origin: live.origin, username: live.username, existing: live.username === 'alice' ? 'v:1' : null });
              } else if (s.kind === 'fill' || s.kind === 'totp') {
                const own = seen !== null && seen === w.pageOrigin;
                expect(sent).toEqual(seen === null ? [] : [{ op: s.kind === 'fill' ? 'login' : 'totp', origin: seen, id: 'v:1' }]);
                expect(r).toMatchObject(seen === null ? { ok: false, error: 'no-site' } : { ok: true, result: own ? 'filled' : 'origin' });
                expect([input('#u'), input('#p'), input('#otp')]).toEqual(!own ? values : s.kind === 'fill' ? ['alice', 'pw-1', values[2]] : [values[0], values[1], '123456']);
                if (own && s.kind === 'fill') {
                  done.fill++;
                  filled.set(tab.id, { password: 'pw-1', at: w.now });
                }
              } else if (s.kind === 'save' || s.kind === 'update') {
                // A write happens once, with exactly the waiting values and for the origin they came from.
                const want = live === undefined ? [] : s.kind === 'save'
                  ? [{ op: 'save', origin: live.origin, title: new URL(live.origin).hostname, username: live.username, password: live.password }]
                  : [{ op: 'update', origin: live.origin, id: 'v:1', password: live.password }];
                expect(sent).toEqual(want);
                expect(r.ok).toBe(live !== undefined);
                done.save += want.length;
                waiting.delete(tab.id);
              } else {
                expect(sent).toEqual([]);
                if (s.kind === 'dismiss') {
                  waiting.delete(tab.id);
                } else if (seen !== null && seen === w.pageOrigin) {
                  keep(tab.id, { origin: seen, username: input('#u'), password: input('#p'), at: w.now });
                }
              }
              break;
            }
          }
          if (s.do !== 'popup') {
            expect(w.app.requests.length).toBe(before);
          }
          // Session storage holds what the model knows, plus at most entries that are too old and not yet read.
          for (const [key, value] of w.session) {
            expect(value).toEqual(waiting.get(Number(key.replace('pending:', ''))));
          }
          for (const [id, x] of waiting) {
            if (w.now - x.at <= 5 * minutes) {
              expect(w.session.get(`pending:${String(id)}`)).toEqual(x);
            }
          }
        }
      }),
      scaled(0.4),
    );
    expect(done.fill).toBeGreaterThan(0);
    expect(done.save).toBeGreaterThan(0);
  });

  it('takes from the content script only complete logins of frame 0 on a web origin, whatever arrives', async () => {
    const values = fc.oneof(
      fc.anything(),
      fc.record({ username: fc.oneof(fc.string(), fc.anything()), password: fc.oneof(fc.string(), fc.anything()), origin: fc.string(), at: fc.integer() }, { requiredKeys: [] }),
    );
    await fc.assert(
      fc.asyncProperty(fc.oneof(fc.constant(0), fc.integer()), fc.oneof(fc.constantFrom(...urls, undefined), fc.webUrl(), fc.string()), values, async (frame, url, v) => {
        const w = new World();
        await w.bg.captured(7, frame, url, v);
        const o = (typeof v === 'object' && v !== null ? v : {}) as Record<string, unknown>;
        const stored = w.session.get('pending:7');
        if (stored === undefined) {
          const complete = typeof o['username'] === 'string' && typeof o['password'] === 'string' && o['password'] !== '';
          expect(complete && frame === 0 && url === urls[0]).toBe(false);
          expect(w.badges.size).toBe(0);
          return;
        }
        expect(frame).toBe(0);
        // The origin comes from the browser, never from the message (BX-25).
        expect(stored).toEqual({ origin: new URL(url!).origin, username: o['username'], password: o['password'], at: w.now });
        expect(new URL(url!).protocol).toMatch(/^https?:$/);
      }),
    );
  });

  it('answers a malformed request of the popup with a plain reason instead of throwing', async () => {
    await fc.assert(
      fc.asyncProperty(fc.oneof(fc.constant(null), fc.constant(undefined), fc.record({ kind: fc.constantFrom('fill', 'save', 'update', 'totp', 'pair-finish'), id: fc.anything(), title: fc.anything(), code: fc.anything() })), async (r) => {
        const w = new World();
        const a = await w.bg.popup(r as never);
        expect(a.ok).toBe(false);
        expect(a.ok || a.error).toMatch(/^[a-z-]+$/);
      }),
      scaled(0.5),
    );
  });
});
