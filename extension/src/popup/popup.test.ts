import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { PopupAnswer, PopupRequest, PopupState } from '../background/service';
import { expectAccessible } from '../test/helpers';
import { errorKey, groupCode, Popup } from './popup';
import { text } from './text';

const site = { origin: 'https://login.example.org', host: 'login.example.org', insecure: false, idn: false };
const form = { password: true, username: true, otp: false, target: null, blocked: false };

function state(fields: Partial<PopupState> = {}): PopupState {
  return {
    paired: true,
    status: 'ok',
    site,
    form,
    candidates: [
      { id: 'v:1', title: 'Forgejo', username: 'alex', totp: true },
      { id: 'v:2', title: '', username: 'admin', totp: false },
    ],
    pending: null,
    ...fields,
  };
}

let root: HTMLElement;
let calls: PopupRequest[];
let answers: ((r: PopupRequest) => PopupAnswer)[];
let closed: ReturnType<typeof vi.fn<() => void>>;

function setup(...next: ((r: PopupRequest) => PopupAnswer)[]): Popup {
  answers = next;
  return new Popup(
    root,
    (r) => {
      calls.push(r);
      const a = answers.shift() ?? ((): PopupAnswer => ({ ok: true }));
      return Promise.resolve(a(r));
    },
    closed,
  );
}

const ok = (s: PopupState) => () => ({ ok: true, state: s }) as PopupAnswer;
const flush = () => new Promise((r) => setTimeout(r, 0));
const byText = (t: string) => Array.from(root.querySelectorAll('button')).find((b) => b.textContent === t)!;
const label = (l: string) => root.querySelector<HTMLButtonElement>(`button[aria-label="${l}"]`)!;

beforeEach(() => {
  document.body.replaceChildren();
  root = document.createElement('main');
  document.body.append(root);
  calls = [];
  closed = vi.fn<() => void>();
  // As in popup.html.
  document.title = 'Symbolon';
  document.documentElement.lang = 'de';
});

describe('Popup', () => {
  it('lists the matching logins as text, focuses the first and fills on a click', async () => {
    const p = setup(ok(state({ candidates: [{ id: 'v:1', title: '<b>x</b>', username: 'alex', totp: false }] })), () => ({ ok: true, result: 'filled' }));
    await p.load();
    expect(root.textContent).toContain('login.example.org · 1 passender Eintrag');
    expect(root.textContent).toContain('<b>x</b>');
    expect(root.querySelector('b b')).toBeNull();
    expect(document.activeElement).toBe(label('Ausfüllen: <b>x</b>'));
    await expectAccessible();
    label('Ausfüllen: <b>x</b>').click();
    await flush();
    expect(calls.at(-1)).toEqual({ kind: 'fill', id: 'v:1', allowTarget: null });
    expect(closed).toHaveBeenCalled();
  });

  it('reports a fill that did not happen and other errors', async () => {
    const p = setup(ok(state()), () => ({ ok: true, result: 'origin' }), () => ({ ok: true, result: 'no-field' }),
      () => ({ ok: true, result: 'target' }), () => ({ ok: true, result: 'blocked' }), () => ({ ok: true }), () => ({ ok: false, error: 'rate' }));
    await p.load();
    expect(root.textContent).toContain('2 passende Einträge');
    expect(root.textContent).toContain('?');
    for (const key of ['fill.origin', 'fill.noField', 'fill.target', 'form.blocked', 'error.error', 'error.rate'] as const) {
      label('Ausfüllen: Forgejo').click();
      await flush();
      expect(root.querySelector('[role="alert"]')?.textContent).toBe(text[key]);
    }
  });

  it('fills a code, or shows it when there is no field', async () => {
    const p = setup(ok(state()), () => ({ ok: true, result: 'filled', code: '123456' }), () => ({ ok: true, result: 'no-field', code: '654321' }),
      () => ({ ok: true, result: 'no-field' }));
    await p.load();
    label('Code: Forgejo').click();
    await flush();
    expect(root.textContent).toContain('Code eingefügt.');
    label('Code: Forgejo').click();
    await flush();
    expect(root.textContent).toContain('Aktueller Code: 654321');
    label('Code: Forgejo').click();
    await flush();
    expect(root.textContent).toContain('Aktueller Code: ');
    expect(calls.at(-1)).toEqual({ kind: 'totp', id: 'v:1' });
  });

  it('warns about http, IDN, form targets and blocked forms', async () => {
    const p = setup(ok(state({ site: { ...site, insecure: true, idn: true }, form: { ...form, target: 'https://auth.example.net' } })),
      () => ({ ok: true, result: 'filled' }));
    await p.load();
    expect(root.textContent).toContain(text['site.insecure']);
    expect(root.textContent).toContain(text['site.idn']);
    expect(root.textContent).toContain('Achtung: Das Formular sendet an https://auth.example.net.');
    expect(byText('Trotzdem ausfüllen')).toBeTruthy();
    label('Ausfüllen: Forgejo').click();
    await flush();
    expect(calls.at(-1)).toEqual({ kind: 'fill', id: 'v:1', allowTarget: 'https://auth.example.net' });
    const q = setup(ok(state({ form: { ...form, blocked: true }, candidates: [{ id: 'v', title: 'x', username: '', totp: false }] })));
    await q.load();
    expect(root.textContent).toContain(text['form.blocked']);
    expect(label('Ausfüllen: x').disabled).toBe(true);
  });

  it('shows the states without logins', async () => {
    for (const [s, want] of [
      [state({ status: 'locked' }), text['status.locked.body']],
      [state({ status: 'no-app' }), text['status.no-app.body']],
      [state({ status: 'error' }), text['status.error.body']],
      [state({ site: null }), text['site.none']],
      [state({ candidates: [], form: null }), text['list.empty']],
    ] as const) {
      await setup(ok(s)).load();
      expect(root.textContent).toContain(want);
    }
    expect(root.querySelector('.tag')?.textContent).toBe('entsperrt');
    await setup(() => ({ ok: false, error: 'no-app' })).load();
    expect(root.textContent).toContain(text['error.no-app']);
    expect(root.querySelector('.tag')).toBeNull();
  });

  it('saves or updates a captured login and dismisses it', async () => {
    const pending = { origin: 'https://login.example.org', username: 'alex', existing: 'v:1' };
    const p = setup(ok(state({ pending })), () => ({ ok: true }), ok(state({ pending: { ...pending, existing: null, username: '' } })),
      () => ({ ok: true }), ok(state()));
    await p.load();
    expect(root.textContent).toContain('Anmeldung für login.example.org speichern?');
    expect(root.textContent).toContain('Benutzer: alex');
    await expectAccessible();
    byText('Passwort aktualisieren').click();
    await flush();
    expect(calls.at(-2)).toEqual({ kind: 'update', id: 'v:1' });
    expect(root.textContent).toContain('Passwort aktualisiert.');
    expect(root.textContent).toContain('(ohne Benutzername)');
    root.querySelector<HTMLInputElement>('#save-title')!.value = 'Mein Login';
    byText('Als neuen Eintrag speichern').click();
    await flush();
    expect(calls.at(-2)).toEqual({ kind: 'save', title: 'Mein Login' });
    expect(root.textContent).toContain('Gespeichert.');
    const q = setup(ok(state({ pending })), () => ({ ok: true }), ok(state()));
    await q.load();
    byText('Verwerfen').click();
    await flush();
    expect(calls.at(-2)).toEqual({ kind: 'dismiss' });
  });

  it('saves the values of the page on request and unpairs', async () => {
    const p = setup(ok(state()), () => ({ ok: true }), ok(state({ pending: { origin: site.origin, username: 'a', existing: null } })),
      () => ({ ok: true }), ok(state({ paired: false })));
    await p.load();
    byText('+ Anmeldung von login.example.org speichern').click();
    await flush();
    expect(calls.at(-2)).toEqual({ kind: 'capture' });
    expect(root.textContent).toContain('Anmeldung für login.example.org speichern?');
    byText('Kopplung aufheben').click();
    await flush();
    expect(calls.at(-2)).toEqual({ kind: 'unpair' });
    expect(root.textContent).toContain(text['pair.intro']);
    expect(root.textContent).not.toContain('Kopplung aufheben');
  });

  it('pairs: shows code_e, takes code_a, reports a wrong code', async () => {
    const p = setup(ok(state({ paired: false })), () => ({ ok: true, code: '48213907' }), () => ({ ok: false, error: 'pairing-code' }),
      () => ({ ok: true }), ok(state()));
    await p.load();
    expect(root.querySelector('.tag')?.textContent).toBe('nicht gekoppelt');
    expect(document.activeElement).toBe(byText('Mit der Desktop-App koppeln'));
    byText('Mit der Desktop-App koppeln').click();
    await flush();
    expect(root.querySelector('[data-testid="code-e"]')?.textContent).toBe('4821 3907');
    await expectAccessible();
    const input = root.querySelector<HTMLInputElement>('#code-a')!;
    expect(document.activeElement).toBe(input);
    input.value = '000000';
    root.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
    await flush();
    expect(root.textContent).toContain(text['error.pairing-code']);
    root.querySelector<HTMLInputElement>('#code-a')!.value = '615204';
    root.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
    await flush();
    expect(calls.at(-2)).toEqual({ kind: 'pair-finish', code: '615204' });
    expect(root.textContent).toContain('Gekoppelt.');
    // A failed reload keeps what is shown.
    const q = setup(ok(state({ paired: false })), () => ({ ok: true }), () => ({ ok: false, error: 'x' }));
    await q.load();
    byText('Mit der Desktop-App koppeln').click();
    await flush();
    expect(root.querySelector('[data-testid="code-e"]')).toBeNull();
  });

  it('shows the tags of every status and maps error words', () => {
    expect(groupCode('615204')).toBe('615 204');
    expect(errorKey('closed')).toBe('error.no-app');
    expect(errorKey('weird')).toBe('error.error');
  });

  it('tags locked, missing and broken apps', async () => {
    for (const [status, tag] of [['locked', 'gesperrt'], ['no-app', 'App fehlt'], ['error', 'Fehler']] as const) {
      await setup(ok(state({ status }))).load();
      expect(root.querySelector('.tag')?.textContent).toBe(tag);
    }
  });
});
