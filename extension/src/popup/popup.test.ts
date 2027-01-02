import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { PopupAnswer, PopupRequest, PopupState } from '../background/service';
import { expectAccessible } from '../test/helpers';
import { errorKey, groupCode, Popup } from './popup';
import { text } from './text';

const site = { origin: 'https://login.example.org', host: 'login.example.org', insecure: false, idn: false };
const form = { password: true, username: true, otp: false, target: null, blocked: false, code: { target: null, blocked: false } };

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
    pairCode: null,
    passkeys: null,
    ...fields,
  };
}

let root: HTMLElement;
let calls: PopupRequest[];
let answers: ((r: PopupRequest) => PopupAnswer)[];
let closed: ReturnType<typeof vi.fn<() => void>>;
const permissions = { request: vi.fn<(h: string) => Promise<boolean>>(), remove: vi.fn<(h: string) => Promise<boolean>>() };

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
    permissions,
  );
}

const ok = (s: PopupState) => () => ({ ok: true, state: s }) as PopupAnswer;
const flush = () => new Promise((r) => setTimeout(r, 0));
const byText = (t: string) => Array.from(root.querySelectorAll('button')).find((b) => b.textContent === t)!;
const label = (l: string) => root.querySelector<HTMLButtonElement>(`button[aria-label="${l}"]`)!;

beforeEach(() => {
  permissions.request.mockReset();
  permissions.remove.mockReset();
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

  it('shows user names and targets with "$" as they are', async () => {
    const target = "https://a$&b$'.example";
    await setup(ok(state({ form: { ...form, target }, pending: { origin: site.origin, username: '$&-$$-alice', existing: null } }))).load();
    expect(root.textContent).toContain(`sendet an ${target}.`);
    expect(root.textContent).toContain('Benutzer: $&-$$-alice');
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
    expect(calls.at(-1)).toEqual({ kind: 'totp', id: 'v:1', allowTarget: null });
  });

  it('fills a code for a foreign target only after its confirmation and otherwise shows it with the reason', async () => {
    const target = 'https://verify.example.net';
    const p = setup(ok(state({ form: { ...form, code: { target, blocked: false } } })), () => ({ ok: true, result: 'target', code: '123456' }),
      () => ({ ok: true, result: 'filled', code: '123456' }));
    await p.load();
    expect(says()).toEqual(['ok entsperrt', `! Achtung: Das Formular für den Code sendet an ${target}.`, 'F', 'Forgejo', 'alex', 'Ausfüllen', 'Code', 'Code trotzdem ausfüllen',
      '?', '', 'admin', 'Ausfüllen', '+ Anmeldung von login.example.org speichern', 'Kopplung aufheben']);
    await expectAccessible();
    label('Code: Forgejo').click();
    await flush();
    expect(calls.at(-1)).toEqual({ kind: 'totp', id: 'v:1', allowTarget: null });
    expect(root.querySelector('[role="alert"]')?.textContent).toBe(text['fill.target']);
    expect(root.textContent).toContain('Aktueller Code: 123456');
    label('Code trotzdem ausfüllen: Forgejo').click();
    await flush();
    expect(calls.at(-1)).toEqual({ kind: 'totp', id: 'v:1', allowTarget: target });
    expect(root.textContent).toContain('Code eingefügt.');
    expect(root.textContent).not.toContain('Aktueller Code');

    // A blocked form or an isolated page never gets the code; the popup still shows it.
    for (const result of ['blocked', 'origin']) {
      await setup(ok(state({ form: { ...form, code: { target: null, blocked: true } } })), () => ({ ok: true, result, code: '654321' })).load();
      label('Code: Forgejo').click();
      await flush();
      expect(root.querySelector('[role="alert"]')?.textContent).toBe(text['form.blocked']);
      expect(root.textContent).toContain('Aktueller Code: 654321');
    }
    // A page that did not report a form: the answer gives the reason.
    await setup(ok(state({ form: null })), () => ({ ok: true, result: 'origin', code: '654321' })).load();
    label('Code: Forgejo').click();
    await flush();
    expect(root.querySelector('[role="alert"]')?.textContent).toBe(text['fill.origin']);
    expect(root.textContent).toContain('Aktueller Code: 654321');
    // Without a login that has codes the target of a code does not matter.
    await setup(ok(state({ form: { ...form, code: { target, blocked: false } }, candidates: [{ id: 'v', title: 'x', username: '', totp: false }] }))).load();
    expect(root.textContent).not.toContain('Achtung');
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
    expect(calls.slice(-2)).toEqual([{ kind: 'update', id: 'v:1' }, { kind: 'state' }]);
    expect(root.querySelector('.msg.ok[role="status"]')?.textContent).toBe('Passwort aktualisiert.');
    expect(root.textContent).toContain('(ohne Benutzername)');
    root.querySelector<HTMLInputElement>('#save-title')!.value = 'Mein Login';
    byText('Als neuen Eintrag speichern').click();
    await flush();
    expect(calls.at(-2)).toEqual({ kind: 'save', title: 'Mein Login' });
    expect(root.querySelector('.msg.ok[role="status"]')?.textContent).toBe('Gespeichert.');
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
    expect(root.querySelector('.msg.ok[role="status"]')?.textContent).toBe('Gekoppelt.');
    // A popup opened again goes on with the running pairing.
    await setup(ok(state({ paired: false, pairCode: '48213907' }))).load();
    expect(root.querySelector('[data-testid="code-e"]')?.textContent).toBe('4821 3907');
    // A pairing that failed for good offers a new start.
    await setup(ok(state({ paired: false, pairCode: '48213907' })), () => ({ ok: false, error: 'pairing-confirm' })).load();
    root.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
    await flush();
    expect(root.textContent).toContain(text['error.pairing-confirm']);
    expect(document.activeElement).toBe(byText('Mit der Desktop-App koppeln'));
    // A failed reload keeps what is shown.
    const q = setup(ok(state({ paired: false })), () => ({ ok: true }), () => ({ ok: false, error: 'x' }));
    await q.load();
    byText('Mit der Desktop-App koppeln').click();
    await flush();
    expect(root.querySelector('[data-testid="code-e"]')).toBeNull();
  });

  /** What the popup says: every text in order; "!" marks warnings, "x" errors, "ok" successes (by class). */
  const says = (): string[] => Array.from(root.querySelectorAll('.tag, p, label, li .t, li .s, li .av, button'), (e) =>
    [['ok', 'ok'], ['warn', '!'], ['bad', 'x']].flatMap(([c, mark]) => (e.classList.contains(c!) ? [`${mark!} `] : [])).join('') + e.textContent);

  it('shows exactly what the state holds', async () => {
    const one = { id: 'v:1', title: ' forgejo', username: 'alex', totp: false };
    await setup(ok(state({ candidates: [one, { ...one, id: 'v:2', title: ' ', totp: true }] }))).load();
    const row = (av: string, title: string, ...buttons: string[]) => [av, title, 'alex', ...buttons];
    expect(says()).toEqual(['ok entsperrt', ...row('F', ' forgejo', 'Ausfüllen'), ...row('?', ' ', 'Ausfüllen', 'Code'),
      '+ Anmeldung von login.example.org speichern', 'Kopplung aufheben']);
    expect(Array.from(root.querySelectorAll('[data-autofocus]'))).toEqual([label('Ausfüllen:  forgejo')]);
    expect(root.querySelector('ul')?.getAttribute('aria-label')).toBe('Passende Anmeldungen');
    expect(root.textContent).toMatch(/^symbolonentsperrt🔒login\.example\.org · 2 passende Einträge/);
    expect(root.textContent).toContain('Alles andere in der Desktop-App');

    // Nothing to save without a password field, and not while a login waits.
    const pending = { origin: site.origin, username: 'alex', existing: null };
    for (const s of [state({ form: { ...form, password: false } }), state({ pending }), state({ form: null })]) {
      await setup(ok(s)).load();
      expect(root.textContent).not.toContain('+ Anmeldung von');
    }
    await setup(ok(state({ candidates: [], pending, site: { ...site, insecure: true } }))).load();
    expect(says()).toEqual(['ok entsperrt', `! ${text['site.insecure']}`, 'Anmeldung für login.example.org speichern?', 'Benutzer: alex', 'Titel',
      'Als neuen Eintrag speichern', 'Verwerfen', text['list.empty'], 'Kopplung aufheben']);
    expect(root.textContent).toContain('⚠login.example.org');
    expect(root.querySelector('[role="group"]')?.getAttribute('aria-label')).toBe('Anmeldung speichern');
  });

  it('says how every action ended', async () => {
    const p = setup(ok(state()), () => ({ ok: true, result: 'filled', code: '1' }), () => ({ ok: true, result: 'no-field', code: '123456' }),
      () => ({ ok: false, error: 'rate' }));
    await p.load();
    const last = async (): Promise<[string | null, string][]> => {
      label('Code: Forgejo').click();
      await flush();
      return Array.from(root.querySelectorAll('.msg')).map((m) => [m.getAttribute('role'), `${m.className}: ${m.textContent}`]);
    };
    expect(await last()).toEqual([['status', 'msg ok: Code eingefügt.']]);
    expect(await last()).toEqual([['alert', `msg bad: ${text['fill.noField']}`], ['status', 'msg ok: Aktueller Code: 123456']]);
    expect(await last()).toEqual([['alert', `msg bad: ${text['error.rate']}`]]);
    expect(closed).not.toHaveBeenCalled();
  });

  it('asks for the second code in a form that does not reload the popup', async () => {
    const p = setup(ok(state({ paired: false })), () => ({ ok: true, code: '48213907' }));
    await p.load();
    expect(calls).toEqual([{ kind: 'state' }]);
    expect(says()).toEqual(['! nicht gekoppelt', text['pair.intro'], 'Mit der Desktop-App koppeln']);
    byText('Mit der Desktop-App koppeln').click();
    await flush();
    expect(calls.at(-1)).toEqual({ kind: 'pair-start' });
    expect(says()).toEqual(['! nicht gekoppelt', text['pair.typeIntoApp'], '4821 3907', text['pair.codeFromApp'], 'Kopplung abschließen']);
    expect(root.querySelector('#code-a')?.getAttribute('autocomplete')).toBe('off');
    const submit = new Event('submit', { cancelable: true });
    root.querySelector('form')!.dispatchEvent(submit);
    expect(submit.defaultPrevented).toBe(true);
    expect(byText('Kopplung abschließen').type).toBe('submit');
  });

  it('has a text for every reason word', () => {
    for (const word of ['locked', 'no-app', 'unpaired', 'busy', 'rate', 'denied', 'not-found', 'pairing-code', 'pairing-confirm'] as const) {
      expect(errorKey(word)).toBe(`error.${word}`);
    }
    expect(errorKey('no-field')).toBe('fill.noField');
    expect(errorKey('constructor')).toBe('error.error');
  });

  it('shows the tags of every status and maps error words', () => {
    expect(groupCode('615204')).toBe('615 204');
    expect(errorKey('closed')).toBe('error.no-app');
    expect(errorKey('weird')).toBe('error.error');
  });

  it('shows status and unpair without a page to fill', async () => {
    for (const [status, tag, body] of [['ok', 'ok entsperrt', 'site.none'], ['locked', '! gesperrt', 'status.locked.body'], ['no-app', 'x App fehlt', 'status.no-app.body']] as const) {
      await setup(ok(state({ status, site: null, form: null, candidates: [] }))).load();
      expect(says()).toEqual([tag, text[body], 'Kopplung aufheben']);
    }
  });

  it('BX-43: switches passkeys on with the question of the browser, and off', async () => {
    const box = () => root.querySelector('[aria-label="Passkeys"]');
    const off = state({ passkeys: { on: false, stored: false, verifies: true } });
    const on = state({ passkeys: { on: true, stored: true, verifies: true } });
    const p = setup(ok(off), ok(on), ok(off), ok(off));
    await p.load();
    expect(box()?.textContent).toBe('PasskeysAuf login.example.org ausgeschaltet.Passkeys auf dieser Seite benutzen');
    await expectAccessible();
    permissions.request.mockResolvedValue(true);
    byText(text['passkeys.enable']).click();
    expect(permissions.request.mock.calls).toEqual([['login.example.org']]); // in the click itself, before anything else
    expect(calls).toEqual([{ kind: 'state' }]);
    await flush();
    expect(box()?.textContent).toBe(`PasskeysAuf login.example.org eingeschaltet.${text['passkeys.use']}Passkeys hier ausschalten`);
    await expectAccessible();
    permissions.remove.mockResolvedValue(true);
    byText(text['passkeys.disable']).click();
    await flush();
    expect(permissions.remove.mock.calls).toEqual([['login.example.org']]);
    expect(byText(text['passkeys.enable'])).toBeDefined();
    // The browser refuses to ask: the popup shows what holds.
    permissions.request.mockRejectedValue(new Error('no gesture'));
    byText(text['passkeys.enable']).click();
    await flush();
    expect(calls.length).toBe(4);
  });

  it('BX-43: says why a host stays off when the extension may use all pages', async () => {
    const off = ok(state({ passkeys: { on: false, stored: false, verifies: true } }));
    const alert = () => root.querySelector('[role="alert"]')?.textContent;
    await setup(off, off, off, ok(state({ passkeys: { on: true, stored: false, verifies: true } }))).load();
    const enable = async (granted: boolean) => {
      permissions.request.mockResolvedValue(granted);
      byText(text['passkeys.enable']).click();
      await flush();
    };
    await enable(true);
    expect(alert()).toBe('Erlaube Symbolon in den Einstellungen des Browsers nur bestimmte Seiten.');
    await expectAccessible();
    await enable(false); // the user refused
    expect(alert()).toBeUndefined();
    await enable(true);
    expect(alert()).toBeUndefined();
  });

  it('BX-48: says when a passkey is there, and why a page may not show its button', async () => {
    await setup(ok(state({ passkeys: { on: false, stored: true, verifies: false } }))).load();
    expect(root.textContent).toContain(text['passkeys.stored']);
    await setup(ok(state({ passkeys: { on: true, stored: false, verifies: false } }))).load();
    expect(root.textContent).toContain('Manche Seiten zeigen den Knopf nur, wenn Symbolon mit PIN oder Sicherheitsschlüssel geschützt ist.');
    expect(root.textContent).not.toContain('lade die Seite neu');
    await setup(ok(state())).load();
    expect(root.querySelector('[aria-label="Passkeys"]')).toBeNull();
  });

  it('tags locked, missing and broken apps', async () => {
    for (const [status, tag] of [['locked', '! gesperrt'], ['no-app', 'x App fehlt'], ['error', 'x Fehler']] as const) {
      await setup(ok(state({ status }))).load();
      expect(says()).toEqual([tag, text[`status.${status}.body`], 'Kopplung aufheben']);
    }
    // No state at all: only the reason, as an alert.
    await setup(() => ({ ok: false, error: 'locked' })).load();
    expect(root.textContent).toBe(`symbolon${text['error.locked']}`);
    expect(root.querySelector('[role="alert"]')?.className).toBe('msg bad');
  });
});
