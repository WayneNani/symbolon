/**
 * The popup (mockup 7 of docs/design/mockups.html): logins that match the page, fill on a click, save a captured
 * login, pairing with the two codes. Plain DOM without a framework or raw HTML: every string from the app or the page
 * is set as text (spec/14 BX-28). The popup talks only to the background (send).
 */
import type { PasskeyState, PendingSave, PopupAnswer, PopupRequest, PopupState } from '../background/service';
import { text, type TextKey } from './text';

export type Send = (r: PopupRequest) => Promise<PopupAnswer>;

/** The browser's own question for a host (BX-43): only the popup may ask it, in the click itself. */
export interface Permissions {
  request(host: string): Promise<boolean>;
  remove(host: string): Promise<boolean>;
}

type Child = Node | string | null | false;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Record<string, string> = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    e.setAttribute(k, v);
  }
  for (const c of children) {
    if (c !== null && c !== false) {
      e.append(c);
    }
  }
  return e;
}

function button(label: string, onClick: () => void, cls = 'btn'): HTMLButtonElement {
  const b = el('button', { type: 'button', class: cls }, label);
  b.addEventListener('click', onClick);
  return b;
}

const shield = 'M12 3 20 6v6c0 5-3.4 8.4-8 9.8C7.4 20.4 4 17 4 12V6z';

function logo(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', 'ico');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', shield);
  svg.append(path);
  return svg;
}

/** Groups digits for reading: 48213907 → "4821 3907", 615204 → "615 204". */
export function groupCode(code: string): string {
  const half = Math.ceil(code.length / 2);
  return `${code.slice(0, half)} ${code.slice(half)}`;
}

/** A text with its placeholder {name} replaced by a value, which is inserted as it is ("$&" has no meaning in it). */
function withValue(key: TextKey, name: string, value: string): string {
  return text[key].replace(`{${name}}`, () => value);
}

export class Popup {
  private state: PopupState | null = null;
  private message: { key: TextKey; tone: 'ok' | 'bad' } | null = null;
  private pairCode: string | null = null;

  constructor(
    private readonly root: HTMLElement,
    private readonly send: Send,
    private readonly close: () => void,
    private readonly permissions: Permissions,
  ) {}

  /** Loads the state and renders it. */
  async load(): Promise<void> {
    const a = await this.send({ kind: 'state' });
    this.state = a.ok ? (a.state ?? null) : null;
    this.pairCode = this.state?.pairCode ?? null;
    if (!a.ok) {
      this.message = { key: errorKey(a.error), tone: 'bad' };
    }
    this.render();
  }

  private async act(r: PopupRequest, done: (a: Extract<PopupAnswer, { ok: true }>) => Promise<void> | void): Promise<void> {
    const a = await this.send(r);
    if (!a.ok) {
      if (r.kind === 'pair-finish' && a.error !== 'pairing-code') {
        this.pairCode = null; // the pairing is over: offer a new start
      }
      this.message = { key: errorKey(a.error), tone: 'bad' };
      this.render();
      return;
    }
    this.message = null;
    await done(a);
  }

  private render(): void {
    const s = this.state;
    const tag = s === null ? null : statusTag(s);
    const top = el('div', { class: 'top' }, logo(), el('b', {}, 'symbolon'), tag === null ? null : el('span', { class: `tag ${tag.tone}` }, text[tag.key]));
    const body: Child[] = [];
    if (this.message !== null) {
      body.push(el('p', { class: `msg ${this.message.tone}`, role: this.message.tone === 'bad' ? 'alert' : 'status' }, text[this.message.key]));
    }
    if (s !== null) {
      body.push(...(s.paired ? this.main(s) : this.pairing()));
    }
    this.root.replaceChildren(top, ...body.filter((c): c is Node | string => c !== null && c !== false));
    this.root.querySelector<HTMLElement>('[data-autofocus]')?.focus();
  }

  private pairing(): Child[] {
    if (this.pairCode === null) {
      const start = button(text['pair.start'], () => {
        void this.act({ kind: 'pair-start' }, (a) => {
          this.pairCode = a.code ?? null;
          this.render();
        });
      }, 'btn p');
      start.setAttribute('data-autofocus', '');
      return [el('div', { class: 'section' }, el('p', {}, text['pair.intro']), start)];
    }
    const input = el('input', { id: 'code-a', inputmode: 'numeric', autocomplete: 'off', maxlength: '7', class: 'code-input', 'data-autofocus': '' });
    const form = el(
      'form',
      { class: 'section' },
      el('p', {}, text['pair.typeIntoApp']),
      el('p', { class: 'code', 'data-testid': 'code-e' }, groupCode(this.pairCode)),
      el('label', { for: 'code-a' }, text['pair.codeFromApp']),
      input,
      el('div', { class: 'row-actions' }, el('button', { type: 'submit', class: 'btn p' }, text['pair.finish'])),
    );
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      void this.act({ kind: 'pair-finish', code: input.value }, async () => {
        this.pairCode = null;
        this.message = { key: 'pair.done', tone: 'ok' };
        await this.reload();
      });
    });
    return [form];
  }

  private async reload(): Promise<void> {
    const a = await this.send({ kind: 'state' });
    this.state = a.ok ? (a.state ?? this.state) : this.state;
    this.render();
  }

  private main(s: PopupState): Child[] {
    const out: Child[] = [];
    if (s.status === 'locked' || s.status === 'no-app' || s.status === 'error') {
      out.push(el('p', { class: 'section muted' }, text[`status.${s.status}.body`]));
      return [...out, this.footer()];
    }
    if (s.site === null) {
      out.push(el('p', { class: 'section muted' }, text['site.none']));
      return [...out, this.footer()];
    }
    const site = s.site;
    const count = s.candidates.length === 1 ? text['site.one'] : withValue('site.other', 'count', String(s.candidates.length));
    out.push(el('div', { class: 'site' }, el('span', { 'aria-hidden': 'true' }, site.insecure ? '⚠' : '🔒'), `${site.host} · ${count}`));
    if (site.insecure) {
      out.push(el('p', { class: 'msg warn' }, text['site.insecure']));
    }
    if (site.idn) {
      out.push(el('p', { class: 'msg warn' }, text['site.idn']));
    }
    const form = s.form;
    if (form?.blocked === true) {
      out.push(el('p', { class: 'msg bad' }, text['form.blocked']));
    } else if (form?.target !== null && form?.target !== undefined) {
      out.push(el('p', { class: 'msg warn' }, withValue('form.target', 'target', form.target)));
    }
    const codeTarget = form?.code.target ?? null;
    if (codeTarget !== null && s.candidates.some((c) => c.totp)) {
      out.push(el('p', { class: 'msg warn' }, withValue('form.codeTarget', 'target', codeTarget)));
    }
    if (s.pending !== null) {
      out.push(this.saveBox(s.pending));
    }
    const list = el('ul', { class: 'list', 'aria-label': text['list.label'] });
    s.candidates.forEach((c, i) => {
      const target = form?.target ?? null;
      const fill = button(target === null ? text['fill'] : text['fill.anyway'], () => {
        void this.act({ kind: 'fill', id: c.id, allowTarget: target }, (a) => {
          this.filled(a.result);
        });
      }, i === 0 ? 'btn p sm' : 'btn sm');
      fill.disabled = form?.blocked === true;
      fill.setAttribute('aria-label', `${text['fill']}: ${c.title}`);
      if (i === 0) {
        fill.setAttribute('data-autofocus', '');
      }
      const actions = el('div', { class: 'tags' }, fill);
      if (c.totp) {
        // Without a confirmation a code for a foreign target is only shown, for typing.
        actions.append(this.codeButton('totp', c, null));
        if (codeTarget !== null) {
          actions.append(this.codeButton('totp.anyway', c, codeTarget));
        }
      }
      list.append(
        el(
          'li',
          { class: 'row' },
          el('div', { class: 'av', 'aria-hidden': 'true' }, (c.title.trim().charAt(0) || '?').toUpperCase()),
          el('div', { class: 'who' }, el('div', { class: 't' }, c.title), el('div', { class: 's' }, c.username)),
          actions,
        ),
      );
    });
    if (s.candidates.length > 0) {
      out.push(list);
    } else {
      out.push(el('p', { class: 'section muted' }, text['list.empty']));
    }
    if (s.pending === null && form?.password === true) {
      out.push(
        button(withValue('save.fromPage', 'host', site.host), () => {
          void this.act({ kind: 'capture' }, () => this.reload());
        }, 'link'),
      );
    }
    if (s.passkeys !== null) {
      out.push(this.passkeyBox(s.passkeys, site.host));
    }
    out.push(this.footer());
    return out;
  }

  /** Passkeys on this page: the browser asks before they go on; the background follows its answer. */
  private passkeyBox(p: PasskeyState, host: string): HTMLElement {
    const change = (ask: (host: string) => Promise<boolean>) => () => {
      this.message = null;
      void ask(host).catch(() => false).then(async (done) => {
        await this.reload();
        // The browser allowed all pages before, so it neither asked nor made a permission for this one (BX-43).
        if (!p.on && done && this.state?.passkeys?.on === false) {
          this.message = { key: 'passkeys.allSites', tone: 'bad' };
          this.render();
        }
      });
    };
    const lines = p.on ? [text[p.verifies ? 'passkeys.use' : 'passkeys.noVerify']] : p.stored ? [text['passkeys.stored']] : [];
    return el(
      'div',
      { class: 'save', role: 'group', 'aria-label': text['passkeys'] },
      el('b', {}, text['passkeys']),
      el('p', { class: 'muted' }, withValue(p.on ? 'passkeys.on' : 'passkeys.off', 'host', host)),
      ...lines.map((l) => el('p', {}, l)),
      p.on
        ? button(text['passkeys.disable'], change((h) => this.permissions.remove(h)), 'btn sm')
        : button(text['passkeys.enable'], change((h) => this.permissions.request(h)), p.stored ? 'btn p sm' : 'btn sm'),
    );
  }

  /** Fills the current code, or shows it with the reason why it is not in the page. */
  private codeButton(key: TextKey, c: { id: string; title: string }, allowTarget: string | null): HTMLButtonElement {
    const b = button(text[key], () => {
      void this.act({ kind: 'totp', id: c.id, allowTarget }, (a) => {
        if (a.result === 'filled') {
          this.message = { key: 'totp.filled', tone: 'ok' };
          this.render();
          return;
        }
        // An isolated page answers "origin"; it was reported as blocked.
        this.message = { key: fillKey(this.state?.form?.code.blocked === true ? 'blocked' : a.result), tone: 'bad' };
        this.render();
        this.showCode(a.code ?? '');
      });
    }, 'btn sm');
    b.setAttribute('aria-label', `${text[key]}: ${c.title}`);
    return b;
  }

  private showCode(code: string): void {
    this.root.append(el('p', { class: 'msg ok', role: 'status' }, withValue('totp.code', 'code', code)));
  }

  private filled(result: string | undefined): void {
    if (result === 'filled') {
      this.close();
      return;
    }
    this.message = { key: fillKey(result), tone: 'bad' };
    this.render();
  }

  private saveBox(p: PendingSave): HTMLElement {
    const host = new URL(p.origin).hostname;
    const title = el('input', { id: 'save-title', value: host, autocomplete: 'off' });
    const actions = el('div', { class: 'row-actions' });
    if (p.existing !== null) {
      const id = p.existing;
      actions.append(
        button(text['save.update'], () => {
          void this.act({ kind: 'update', id }, async () => {
            this.message = { key: 'save.updated', tone: 'ok' };
            await this.reload();
          });
        }, 'btn p sm'),
      );
    }
    actions.append(
      button(text['save.new'], () => {
        void this.act({ kind: 'save', title: title.value }, async () => {
          this.message = { key: 'save.saved', tone: 'ok' };
          await this.reload();
        });
      }, p.existing === null ? 'btn p sm' : 'btn sm'),
      button(text['save.dismiss'], () => {
        void this.act({ kind: 'dismiss' }, () => this.reload());
      }, 'btn sm'),
    );
    return el(
      'div',
      { class: 'save', role: 'group', 'aria-label': text['save.label'] },
      el('p', {}, withValue('save.question', 'host', host)),
      el('p', { class: 'muted' }, withValue('save.user', 'user', p.username === '' ? text['save.noUser'] : p.username)),
      el('label', { for: 'save-title' }, text['save.title']),
      title,
      actions,
    );
  }

  private footer(): HTMLElement {
    const f = el('div', { class: 'site foot' }, text['footer']);
    if (this.state?.paired === true) {
      f.append(
        button(text['unpair'], () => {
          void this.act({ kind: 'unpair' }, () => this.reload());
        }, 'link'),
      );
    }
    return f;
  }
}

function statusTag(s: PopupState): { key: TextKey; tone: string } | null {
  if (!s.paired) {
    return { key: 'tag.unpaired', tone: 'warn' };
  }
  switch (s.status) {
    case 'ok':
      return { key: 'tag.unlocked', tone: 'ok' };
    case 'locked':
      return { key: 'tag.locked', tone: 'warn' };
    case 'no-app':
      return { key: 'tag.noApp', tone: 'bad' };
    default:
      return { key: 'tag.error', tone: 'bad' };
  }
}

function fillKey(result: string | undefined): TextKey {
  switch (result) {
    case 'origin':
      return 'fill.origin';
    case 'no-field':
      return 'fill.noField';
    case 'blocked':
      return 'form.blocked';
    case 'target':
      return 'fill.target';
    default:
      return 'error.error';
  }
}

const errorKeys = new Map<string, TextKey>(Object.entries({
  locked: 'error.locked',
  'no-app': 'error.no-app',
  closed: 'error.no-app',
  unpaired: 'error.unpaired',
  busy: 'error.busy',
  rate: 'error.rate',
  denied: 'error.denied',
  'not-found': 'error.not-found',
  'pairing-code': 'error.pairing-code',
  'pairing-confirm': 'error.pairing-confirm',
  'no-field': 'fill.noField',
}));

export function errorKey(error: string): TextKey {
  return errorKeys.get(error) ?? 'error.error';
}
