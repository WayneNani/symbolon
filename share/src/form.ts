/**
 * What the recipient page of share links (page.ts, spec/08 §6) and the submitter page of request links
 * (request/page.ts, spec/18 §8) have in common: parse the fragment and remove it from the address bar, wait for the
 * click (SL-17, RL-17), ask for the password, and for a link with email (spec/18 §10.6) have the server mail a code
 * and ask for it. Everything is rendered with text nodes only (SL-19, RL-19).
 */
import { FetchError, type Fetch, type FetchFailure } from './api';

export interface Deps {
  /** location.hash, including "#". */
  hash: string;
  /** removes the fragment from the address bar and the current history entry. */
  clearHash: () => void;
  /** the instance's origin; a page fetches only its own API paths there. */
  origin: string;
  subtle: SubtleCrypto;
  fetch: Fetch;
}

/** The texts both pages show. */
export const common = {
  passwordHint: 'Für diesen Link brauchst du zusätzlich ein Passwort, das du auf einem anderen Weg bekommen hast.',
  passwordLabel: 'Passwort',
  requestCode: 'Code per E-Mail anfordern',
  codeSent: 'Wir haben einen 6-stelligen Code an die angegebene Adresse geschickt. Er gilt 10 Minuten.',
  codeLabel: 'Code aus der E-Mail',
  resend: 'Neuen Code senden',
  hide: 'Verbergen',
  errors: {
    link: 'Dieser Link ist unvollständig oder beschädigt. Prüfe, ob du ihn vollständig kopiert hast.',
    password: 'Bitte gib das Passwort ein.',
    denied: 'Das Passwort ist falsch.',
    limited: 'Zu viele Versuche. Bitte warte einen Moment und versuche es dann noch einmal.',
    code: 'Der Code ist falsch oder abgelaufen. Prüfe ihn oder fordere einen neuen an.',
    codeFormat: 'Bitte gib die 6 Ziffern aus der E-Mail ein.',
    server: 'Der Server hat nicht wie erwartet geantwortet. Versuche es später noch einmal.',
    network: 'Der Server ist gerade nicht erreichbar. Versuche es später noch einmal.',
  },
} as const;

/** FormError is a failure as the page explains it; retry keeps the form so the user can try again. */
export interface FormError {
  text: string;
  retry: boolean;
}

/** fail shows a failure and calls retry or end. */
export type FailFn = (e: unknown, retry: () => void, end: () => void) => void;

export interface Ui {
  status: HTMLElement;
  alert: HTMLElement;
  fail: FailFn;
}

/** Flow is what a page adds: K are the derived keys of its link, O what an opened link gives. */
export interface Flow<L, K, O> {
  heading: string;
  intro: readonly string[];
  mailHint: string;
  working: string;
  /** the text for a link that is expired, used up or revoked. */
  gone: string;
  parse: (fragment: string) => L;
  /** the button that opens the link. */
  openLabel: (link: L) => string;
  derive: (link: L, password: string) => Promise<K>;
  sendCode: (link: L, keys: K) => Promise<void>;
  open: (link: L, keys: K, code: string) => Promise<O>;
  /** explains an error of the page's own checks. */
  explain: (e: unknown) => FormError;
  render: (doc: Document, link: L, opened: O, ui: Ui) => Node[];
}

type Child = Node | string;

export function el<K extends keyof HTMLElementTagNameMap>(doc: Document, tag: K, attrs: Record<string, string> = {},
  ...children: Child[]): HTMLElementTagNameMap[K] {
  const e = doc.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    e.setAttribute(k, v);
  }
  e.append(...children);
  return e;
}

/** until formats the end of a link's validity (Unix seconds). */
export function until(seconds: number): string {
  return new Date(seconds * 1000).toLocaleString('de-DE', { dateStyle: 'long', timeStyle: 'short' });
}

/** codePattern is the form of a mailed code (MC-5). */
const codePattern = /^[0-9]{6}$/;

/** run renders a page into root. */
export function run<L extends { password: boolean; email?: boolean }, K, O>(root: HTMLElement, deps: Deps,
  flow: Flow<L, K, O>): void {
  const doc = root.ownerDocument;
  const status = el(doc, 'p', { role: 'status', 'aria-live': 'polite', class: 'status' });
  const alert = el(doc, 'p', { role: 'alert', class: 'error' });
  const main = el(doc, 'main', {}, el(doc, 'h1', {}, flow.heading));
  root.replaceChildren(main);
  let link: L;
  try {
    link = flow.parse(deps.hash.replace(/^#/, ''));
  } catch {
    alert.textContent = common.errors.link;
    main.append(alert);
    return;
  } finally {
    deps.clearHash();
  }
  const explainFetch = (failure: FetchFailure): FormError => failure === 'gone' ? { text: flow.gone, retry: false }
    : { text: common.errors[failure], retry: true };
  const fail: FailFn = (e, retry, end) => {
    const error = e instanceof FetchError ? explainFetch(e.failure) : flow.explain(e);
    status.textContent = '';
    alert.textContent = error.text;
    (error.retry ? retry : end)();
  };
  const ui = { status, alert, fail };
  const show = (opened: O): void => {
    status.textContent = '';
    main.replaceChildren(...flow.render(doc, link, opened, ui));
  };

  const email = link.email === true;
  const form = el(doc, 'form', { novalidate: '' });
  const button = el(doc, 'button', { type: 'submit' }, email ? common.requestCode : flow.openLabel(link));
  let input: HTMLInputElement | null = null;
  if (link.password) {
    input = el(doc, 'input', { id: 'password', type: 'password', autocomplete: 'off', required: '' });
    form.append(el(doc, 'p', {}, common.passwordHint), el(doc, 'label', { for: 'password' }, common.passwordLabel), input);
  }
  if (email) {
    form.append(el(doc, 'p', {}, flow.mailHint));
  }
  form.append(button);
  main.append(...flow.intro.map((text) => el(doc, 'p', {}, text)), form, status, alert);
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    button.disabled = true;
    alert.textContent = '';
    status.textContent = flow.working;
    void flow.derive(link, input?.value ?? '').then(async (keys) => {
      if (!email) {
        show(await flow.open(link, keys, ''));
        return;
      }
      await flow.sendCode(link, keys);
      status.textContent = common.codeSent;
      form.replaceWith(codeForm(doc, link, keys, flow, ui, show));
      doc.getElementById('code')?.focus();
    }).catch((e: unknown) => {
      fail(e, () => {
        button.disabled = false;
        input?.focus();
      }, () => { form.remove(); });
    });
  });
}

/** codeForm is the second step of a link with email: the code field, the button that opens and "Neuen Code senden". */
function codeForm<L, K, O>(doc: Document, link: L, keys: K, flow: Flow<L, K, O>, ui: Ui,
  show: (opened: O) => void): HTMLFormElement {
  const form = el(doc, 'form', { novalidate: '' });
  const code = el(doc, 'input', { id: 'code', type: 'text', inputmode: 'numeric', autocomplete: 'off', maxlength: '6',
    spellcheck: 'false', required: '' });
  const submit = el(doc, 'button', { type: 'submit' }, flow.openLabel(link));
  const resend = el(doc, 'button', { type: 'button' }, common.resend);
  form.append(el(doc, 'label', { for: 'code' }, common.codeLabel), code, submit, resend);
  const end = (): void => { form.remove(); };
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const value = code.value.trim();
    ui.alert.textContent = '';
    if (!codePattern.test(value)) {
      ui.alert.textContent = common.errors.codeFormat;
      code.focus();
      return;
    }
    submit.disabled = true;
    ui.status.textContent = flow.working;
    void flow.open(link, keys, value).then(show, (e: unknown) => {
      ui.fail(e, () => {
        submit.disabled = false;
        code.focus();
      }, end);
    });
  });
  resend.addEventListener('click', () => {
    resend.disabled = true;
    ui.alert.textContent = '';
    void flow.sendCode(link, keys).then(() => {
      ui.status.textContent = common.codeSent;
      resend.disabled = false;
    }, (e: unknown) => { ui.fail(e, () => { resend.disabled = false; }, end); });
  });
  return form;
}
