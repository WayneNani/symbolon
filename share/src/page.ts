/**
 * The recipient page (spec/08 §6): parse the fragment and remove it from the address bar, wait for the recipient's
 * click (SL-17), derive the keys, fetch once, check meta and ciphertext (SL-8, SL-9) and render the content with
 * text nodes only (SL-19). Concealed values enter the DOM only after "Anzeigen" and leave it on "Verbergen". A link
 * with email (spec/18 §10.6) first asks the server to mail a code to the address the sender sealed and opens with
 * the code the recipient types; the page never sees the address.
 */
import { FetchError, openShare, sendShareCode, type Fetch, type FetchFailure } from './api';
import { caeadGcmOpen, deriveKeys, type Keys } from './crypto';
import { parseContent, parseFragment, parseMeta, ShareError, type Content, type Failure, type Link, type Meta } from './link';

export interface Deps {
  /** location.hash, including "#". */
  hash: string;
  /** removes the fragment from the address bar and the current history entry. */
  clearHash: () => void;
  /** the instance's origin; the page fetches only origin + openPath. */
  origin: string;
  subtle: SubtleCrypto;
  fetch: Fetch;
  copy: (text: string) => Promise<void>;
}

export const messages = {
  heading: 'Geschützter Inhalt',
  intro: 'Jemand hat dir mit Symbolon einen geschützten Inhalt geschickt. Er wird erst in deinem Browser ' +
    'entschlüsselt; der Server kann ihn nicht lesen.',
  limited: 'Der Link lässt sich nur begrenzt oft öffnen. Öffne ihn erst, wenn du den Inhalt brauchst.',
  passwordHint: 'Für diesen Link brauchst du zusätzlich ein Passwort, das du auf einem anderen Weg bekommen hast.',
  passwordLabel: 'Passwort',
  show: 'Inhalt anzeigen',
  open: 'Öffnen',
  mailHint: 'Der Absender möchte, dass du deine E-Mail-Adresse bestätigst. Dafür bekommst du einen Code an die ' +
    'Adresse, die er angegeben hat.',
  requestCode: 'Code per E-Mail anfordern',
  codeSent: 'Wir haben einen 6-stelligen Code an die angegebene Adresse geschickt. Er gilt 10 Minuten.',
  codeLabel: 'Code aus der E-Mail',
  resend: 'Neuen Code senden',
  working: 'Wird entschlüsselt …',
  untitled: 'Geteilter Inhalt',
  save: 'Speichere jetzt, was du brauchst: Der Link funktioniert vielleicht kein zweites Mal.',
  reveal: 'Anzeigen',
  hide: 'Verbergen',
  copy: 'Kopieren',
  copied: 'Kopiert.',
  copyFailed: 'Kopieren war nicht möglich.',
  hidden: 'verborgen',
  validity: (until: string, views: number) =>
    `Gültig bis ${until}, höchstens ${views} ${views === 1 ? 'Abruf' : 'Abrufe'}.`,
  errors: {
    link: 'Dieser Link ist unvollständig oder beschädigt. Prüfe, ob du ihn vollständig kopiert hast.',
    password: 'Bitte gib das Passwort ein.',
    denied: 'Das Passwort ist falsch.',
    gone: 'Dieser Link ist abgelaufen, wurde schon so oft wie erlaubt geöffnet oder wurde widerrufen.',
    limited: 'Zu viele Versuche. Bitte warte einen Moment und versuche es dann noch einmal.',
    code: 'Der Code ist falsch oder abgelaufen. Prüfe ihn oder fordere einen neuen an.',
    codeFormat: 'Bitte gib die 6 Ziffern aus der E-Mail ein.',
    server: 'Der Server hat nicht wie erwartet geantwortet. Versuche es später noch einmal.',
    network: 'Der Server ist gerade nicht erreichbar. Versuche es später noch einmal.',
    tampered: 'Der Inhalt wurde verändert oder das Passwort ist falsch. Vertraue diesem Inhalt nicht und frag ' +
      'beim Absender nach.',
  },
} as const;

type ErrorKey = keyof typeof messages.errors;

/** retryable failures keep the form so the recipient can try again. */
const retryable = new Set<ErrorKey>(['password', 'denied', 'limited', 'code', 'server', 'network']);

function errorKey(e: unknown): ErrorKey {
  if (e instanceof FetchError) {
    const map: Record<FetchFailure, ErrorKey> = { gone: 'gone', denied: 'denied', limited: 'limited', code: 'code',
      server: 'server', network: 'network' };
    return map[e.failure];
  }
  if (e instanceof ShareError) {
    const map: Record<Failure, ErrorKey> = { link: 'link', password: 'password', meta: 'tampered',
      content: 'tampered', integrity: 'tampered' };
    return map[e.failure];
  }
  return 'tampered';
}

type Child = Node | string;

function el<K extends keyof HTMLElementTagNameMap>(doc: Document, tag: K, attrs: Record<string, string> = {},
  ...children: Child[]): HTMLElementTagNameMap[K] {
  const e = doc.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    e.setAttribute(k, v);
  }
  e.append(...children);
  return e;
}

/** open derives the keys, fetches and checks the share; it throws ShareError or FetchError. */
export async function open(deps: Deps, link: Link, password: string): Promise<{ content: Content; meta: Meta }> {
  return openWith(deps, link, await deriveKeys(deps.subtle, link, password), '');
}

/** openWith fetches and checks the share with derived keys and, for a link with email, the mailed code. */
export async function openWith(deps: Deps, link: Link, keys: Keys, code: string): Promise<{ content: Content; meta: Meta }> {
  const { meta, blob } = await openShare(deps.fetch, deps.origin, link.id, keys.access, code);
  const m = parseMeta(meta, link);
  const pt = await caeadGcmOpen(deps.subtle, keys.enc, 'share', meta, blob);
  return { content: parseContent(pt), meta: m };
}

/** requestCode derives the keys and asks the server to mail a code (spec/18 MC-5); it returns the keys. */
export async function requestCode(deps: Deps, link: Link, password: string): Promise<Keys> {
  const keys = await deriveKeys(deps.subtle, link, password);
  await sendShareCode(deps.fetch, deps.origin, link.id, keys.access, keys.mail);
  return keys;
}

/** codePattern is the form of a mailed code (MC-5). */
const codePattern = /^[0-9]{6}$/;

/** start renders the page into root. */
export function start(root: HTMLElement, deps: Deps): void {
  const doc = root.ownerDocument;
  const status = el(doc, 'p', { role: 'status', 'aria-live': 'polite', class: 'status' });
  const main = el(doc, 'main', {}, el(doc, 'h1', {}, messages.heading));
  root.replaceChildren(main);
  let link: Link;
  try {
    link = parseFragment(deps.hash.replace(/^#/, ''));
  } catch {
    main.append(el(doc, 'p', { role: 'alert', class: 'error' }, messages.errors.link));
    return;
  } finally {
    deps.clearHash();
  }
  const email = link.email === true;
  const form = el(doc, 'form', { novalidate: '' });
  const button = el(doc, 'button', { type: 'submit' },
    email ? messages.requestCode : link.password ? messages.open : messages.show);
  let input: HTMLInputElement | null = null;
  if (link.password) {
    input = el(doc, 'input', { id: 'password', type: 'password', autocomplete: 'off', required: '' });
    form.append(el(doc, 'p', {}, messages.passwordHint), el(doc, 'label', { for: 'password' }, messages.passwordLabel),
      input);
  }
  if (email) {
    form.append(el(doc, 'p', {}, messages.mailHint));
  }
  form.append(button);
  const alert = el(doc, 'p', { role: 'alert', class: 'error' });
  main.append(el(doc, 'p', {}, messages.intro), el(doc, 'p', {}, messages.limited), form, status, alert);
  const fail = (e: unknown, retry: () => void, end: () => void): void => {
    const key = errorKey(e);
    status.textContent = '';
    alert.textContent = messages.errors[key];
    if (retryable.has(key)) {
      retry();
      return;
    }
    end();
  };
  const show = ({ content, meta }: { content: Content; meta: Meta }): void => {
    main.replaceChildren(...renderContent(doc, deps, content, meta, status));
  };
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    button.disabled = true;
    alert.textContent = '';
    status.textContent = messages.working;
    const retry = (): void => {
      button.disabled = false;
      input?.focus();
    };
    if (email) {
      void requestCode(deps, link, input?.value ?? '').then((keys) => {
        status.textContent = messages.codeSent;
        form.replaceWith(codeForm(doc, deps, link, keys, { status, alert, fail, show }));
        doc.getElementById('code')?.focus();
      }, (e: unknown) => { fail(e, retry, () => { form.remove(); }); });
      return;
    }
    void open(deps, link, input?.value ?? '').then(show, (e: unknown) => { fail(e, retry, () => { form.remove(); }); });
  });
}

interface Ui {
  status: HTMLElement;
  alert: HTMLElement;
  fail: (e: unknown, retry: () => void, end: () => void) => void;
  show: (opened: { content: Content; meta: Meta }) => void;
}

/** codeForm is the second step of a link with email: the code field, "Inhalt anzeigen" and "Neuen Code senden". */
function codeForm(doc: Document, deps: Deps, link: Link, keys: Keys, ui: Ui): HTMLFormElement {
  const form = el(doc, 'form', { novalidate: '' });
  const code = el(doc, 'input', { id: 'code', type: 'text', inputmode: 'numeric', autocomplete: 'off', maxlength: '6',
    spellcheck: 'false', required: '' });
  const show = el(doc, 'button', { type: 'submit' }, messages.show);
  const resend = el(doc, 'button', { type: 'button' }, messages.resend);
  form.append(el(doc, 'label', { for: 'code' }, messages.codeLabel), code, show, resend);
  const end = (): void => { form.remove(); };
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const value = code.value.trim();
    ui.alert.textContent = '';
    if (!codePattern.test(value)) {
      ui.alert.textContent = messages.errors.codeFormat;
      code.focus();
      return;
    }
    show.disabled = true;
    ui.status.textContent = messages.working;
    void openWith(deps, link, keys, value).then(ui.show, (e: unknown) => {
      ui.fail(e, () => {
        show.disabled = false;
        code.focus();
      }, end);
    });
  });
  resend.addEventListener('click', () => {
    resend.disabled = true;
    ui.alert.textContent = '';
    void sendShareCode(deps.fetch, deps.origin, link.id, keys.access, keys.mail).then(() => {
      ui.status.textContent = messages.codeSent;
      resend.disabled = false;
    }, (e: unknown) => { ui.fail(e, () => { resend.disabled = false; }, end); });
  });
  return form;
}

function renderContent(doc: Document, deps: Deps, content: Content, meta: Meta, status: HTMLElement): Node[] {
  const until = new Date(meta.expires * 1000).toLocaleString('de-DE', { dateStyle: 'long', timeStyle: 'short' });
  const list = el(doc, 'dl');
  content.fields.forEach((f, i) => {
    const valueId = `value-${i}`;
    const value = el(doc, 'span', { id: valueId, class: 'value' });
    const actions = el(doc, 'span', { class: 'actions' });
    if (f.concealed) {
      value.append(el(doc, 'span', { 'aria-hidden': 'true' }, '••••••••••••'), el(doc, 'span', { class: 'sr-only' },
        messages.hidden));
      const toggle = el(doc, 'button', { type: 'button', 'aria-controls': valueId, 'aria-expanded': 'false' },
        messages.reveal);
      toggle.addEventListener('click', () => {
        const shown = toggle.getAttribute('aria-expanded') === 'true';
        if (shown) {
          value.replaceChildren(el(doc, 'span', { 'aria-hidden': 'true' }, '••••••••••••'),
            el(doc, 'span', { class: 'sr-only' }, messages.hidden));
        } else {
          value.replaceChildren(f.value);
        }
        toggle.setAttribute('aria-expanded', String(!shown));
        toggle.textContent = shown ? messages.reveal : messages.hide;
      });
      actions.append(toggle);
    } else {
      value.append(f.value);
    }
    const copy = el(doc, 'button', { type: 'button' }, messages.copy);
    copy.setAttribute('aria-label', `${f.name || messages.untitled}: ${messages.copy}`);
    copy.addEventListener('click', () => {
      void deps.copy(f.value).then(() => { status.textContent = messages.copied; },
        () => { status.textContent = messages.copyFailed; });
    });
    actions.append(copy);
    list.append(el(doc, 'dt', {}, f.name || messages.untitled), el(doc, 'dd', {}, value, actions));
  });
  status.textContent = '';
  return [el(doc, 'h1', {}, content.title || messages.untitled), el(doc, 'p', { class: 'meta' },
    messages.validity(until, meta.maxViews)), list, el(doc, 'p', {}, messages.save), status];
}
