/**
 * The submitter page (spec/18 §8): parse the fragment and remove it from the address bar, wait for the click
 * (RL-17), derive the keys, fetch terms and form, check them against the link (18 §4: terms, CAEAD-GCM, pin, form,
 * key), render one input per field with text nodes only (RL-19), and on "Senden" seal the values to the
 * requester's key (18 §6) and submit them once. A link with email (18 §10.6) first asks the server to mail a code to
 * the address the requester sealed; the code opens the request and goes with the submission.
 */
import { FetchError, type Fetch, type FetchFailure } from '../api';
import { caeadGcmOpen, concat, label } from '../crypto';
import { openRequest, sendRequestCode, submitRequest } from './api';
import { checkPublicKey, seal } from './hpke';
import { checkPin, deriveKeys, type Keys } from './keys';
import { maxBlob, parseForm, parseFragment, parseTerms, RequestError, type Failure, type Form, type Link,
  type Terms } from './link';
import { encodePayload } from './payload';

export interface Deps {
  /** location.hash, including "#". */
  hash: string;
  /** removes the fragment from the address bar and the current history entry. */
  clearHash: () => void;
  /** the instance's origin; the page fetches only origin + openPath and origin + submitPath. */
  origin: string;
  subtle: SubtleCrypto;
  fetch: Fetch;
}

export const messages = {
  heading: 'Anfrage',
  intro: 'Jemand bittet dich mit Symbolon, Zugangsdaten oder ein anderes Geheimnis zu schicken. Was du eingibst, ' +
    'wird in deinem Browser verschlüsselt: Nur die Person, die dir diesen Link geschickt hat, kann es lesen. Der ' +
    'Server speichert es nur verschlüsselt.',
  passwordHint: 'Für diesen Link brauchst du zusätzlich ein Passwort, das du auf einem anderen Weg bekommen hast.',
  passwordLabel: 'Passwort',
  open: 'Anfrage öffnen',
  mailHint: 'Die Person möchte, dass du deine E-Mail-Adresse bestätigst. Dafür bekommst du einen Code an die ' +
    'Adresse, die sie angegeben hat.',
  requestCode: 'Code per E-Mail anfordern',
  codeSent: 'Wir haben einen 6-stelligen Code an die angegebene Adresse geschickt. Er gilt 10 Minuten.',
  codeLabel: 'Code aus der E-Mail',
  resend: 'Neuen Code senden',
  working: 'Wird geprüft …',
  purpose: 'Worum es geht',
  verify: 'Prüfe, ob du diese Anfrage erwartet hast. Wenn nicht, frag bei der Person auf einem anderen Weg nach, ' +
    'bevor du etwas sendest. Erst mit „Senden“ verlässt etwas deinen Browser.',
  show: 'Anzeigen',
  hide: 'Verbergen',
  send: 'Senden',
  sending: 'Wird verschlüsselt und gesendet …',
  sent: 'Gesendet. Nur die Person, die dich gefragt hat, kann es lesen. Du kannst diese Seite jetzt schließen.',
  validity: (until: string, n: number) =>
    `Offen bis ${until}, höchstens ${n} ${n === 1 ? 'Einreichung' : 'Einreichungen'}.`,
  errors: {
    link: 'Dieser Link ist unvollständig oder beschädigt. Prüfe, ob du ihn vollständig kopiert hast.',
    password: 'Bitte gib das Passwort ein.',
    denied: 'Das Passwort ist falsch.',
    gone: 'Diese Anfrage ist abgelaufen, wurde schon so oft beantwortet wie erlaubt oder wurde widerrufen.',
    limited: 'Zu viele Versuche. Bitte warte einen Moment und versuche es dann noch einmal.',
    code: 'Der Code ist falsch oder abgelaufen. Prüfe ihn oder fordere einen neuen an.',
    codeFormat: 'Bitte gib die 6 Ziffern aus der E-Mail ein.',
    codeExpired: 'Die Bestätigung ist abgelaufen. Öffne den Link noch einmal und fordere einen neuen Code an.',
    server: 'Der Server hat nicht wie erwartet geantwortet. Versuche es später noch einmal.',
    network: 'Der Server ist gerade nicht erreichbar. Versuche es später noch einmal.',
    tampered: 'Die Anfrage wurde verändert oder das Passwort ist falsch. Sende nichts und frag bei der Person nach.',
    payload: 'Die Eingaben sind zu lang. Kürze sie und versuche es noch einmal.',
  },
} as const;

type ErrorKey = keyof typeof messages.errors;

/** retryable failures keep the form so the user can try again. */
const retryable = new Set<ErrorKey>(['password', 'denied', 'limited', 'code', 'server', 'network', 'payload']);

function errorKey(e: unknown): ErrorKey {
  if (e instanceof FetchError) {
    const map: Record<FetchFailure, ErrorKey> = { gone: 'gone', denied: 'denied', limited: 'limited', code: 'code',
      server: 'server', network: 'network' };
    return map[e.failure];
  }
  if (e instanceof RequestError) {
    const map: Record<Failure, ErrorKey> = { link: 'link', password: 'password', terms: 'tampered', form: 'tampered',
      integrity: 'tampered', pin: 'tampered', payload: 'payload' };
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

/** An opened request: what the page checked and needs for the submission (code: "" without email). */
export interface Opened {
  keys: Keys;
  terms: Terms;
  form: Form;
  code: string;
}

/** open derives the keys, fetches and checks terms and form (18 §4); it throws RequestError or FetchError. */
export async function open(deps: Deps, link: Link, password: string): Promise<Opened> {
  return openWith(deps, link, await deriveKeys(deps.subtle, link, password), '');
}

/** requestCode derives the keys and asks the server to mail a code (18 MC-5); it returns the keys. */
export async function requestCode(deps: Deps, link: Link, password: string): Promise<Keys> {
  const keys = await deriveKeys(deps.subtle, link, password);
  await sendRequestCode(deps.fetch, deps.origin, link.id, keys.access, keys.mail);
  return keys;
}

/** openWith fetches and checks terms and form with derived keys and, for a link with email, the mailed code. */
export async function openWith(deps: Deps, link: Link, keys: Keys, code: string): Promise<Opened> {
  const { terms, blob } = await openRequest(deps.fetch, deps.origin, link.id, keys.access, code);
  const t = parseTerms(terms, link);
  if (blob.length > maxBlob) {
    throw new RequestError('integrity');
  }
  let formBytes: Uint8Array<ArrayBuffer>;
  try {
    formBytes = await caeadGcmOpen(deps.subtle, keys.form, 'request-meta', terms, blob);
  } catch {
    throw new RequestError('integrity');
  }
  await checkPin(deps.subtle, link, terms, formBytes);
  const form = parseForm(formBytes);
  await checkPublicKey(deps.subtle, form.pk);
  return { keys, terms: t, form, code };
}

/** codePattern is the form of a mailed code (MC-5). */
const codePattern = /^[0-9]{6}$/;

/** sealValues encodes and seals the values for the opened request (18 §6); scalar fixes the ephemeral key (tests). */
export async function sealValues(subtle: SubtleCrypto, link: Link, opened: Opened, values: string[],
  scalar?: Uint8Array<ArrayBuffer>): Promise<{ enc: Uint8Array<ArrayBuffer>; ct: Uint8Array<ArrayBuffer> }> {
  const payload = encodePayload(values, opened.form.fields.length);
  return seal(subtle, opened.form.pk, concat(label('request'), link.id), link.pin, payload, scalar);
}

/** start renders the page into root. */
export function start(root: HTMLElement, deps: Deps): void {
  const doc = root.ownerDocument;
  const status = el(doc, 'p', { role: 'status', 'aria-live': 'polite', class: 'status' });
  const alert = el(doc, 'p', { role: 'alert', class: 'error' });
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
  const button = el(doc, 'button', { type: 'submit' }, email ? messages.requestCode : messages.open);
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
  main.append(el(doc, 'p', {}, messages.intro), form, status, alert);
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
  const show = (opened: Opened): void => {
    status.textContent = '';
    main.replaceChildren(...renderForm(doc, deps, link, opened, status, alert, fail));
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

type FailFn = (e: unknown, retry: () => void, end: () => void) => void;

interface Ui {
  status: HTMLElement;
  alert: HTMLElement;
  fail: FailFn;
  show: (opened: Opened) => void;
}

/** codeForm is the second step of a link with email: the code field, "Anfrage öffnen" and "Neuen Code senden". */
function codeForm(doc: Document, deps: Deps, link: Link, keys: Keys, ui: Ui): HTMLFormElement {
  const form = el(doc, 'form', { novalidate: '' });
  const code = el(doc, 'input', { id: 'code', type: 'text', inputmode: 'numeric', autocomplete: 'off', maxlength: '6',
    spellcheck: 'false', required: '' });
  const submit = el(doc, 'button', { type: 'submit' }, messages.open);
  const resend = el(doc, 'button', { type: 'button' }, messages.resend);
  form.append(el(doc, 'label', { for: 'code' }, messages.codeLabel), code, submit, resend);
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
    submit.disabled = true;
    ui.status.textContent = messages.working;
    void openWith(deps, link, keys, value).then(ui.show, (e: unknown) => {
      ui.fail(e, () => {
        submit.disabled = false;
        code.focus();
      }, end);
    });
  });
  resend.addEventListener('click', () => {
    resend.disabled = true;
    ui.alert.textContent = '';
    void sendRequestCode(deps.fetch, deps.origin, link.id, keys.access, keys.mail).then(() => {
      ui.status.textContent = messages.codeSent;
      resend.disabled = false;
    }, (e: unknown) => { ui.fail(e, () => { resend.disabled = false; }, end); });
  });
  return form;
}

function renderForm(doc: Document, deps: Deps, link: Link, opened: Opened, status: HTMLElement, alert: HTMLElement,
  fail: FailFn): Node[] {
  const until = new Date(opened.terms.expires * 1000).toLocaleString('de-DE', { dateStyle: 'long', timeStyle: 'short' });
  const form = el(doc, 'form', { novalidate: '' });
  const inputs: (HTMLInputElement | HTMLTextAreaElement)[] = [];
  opened.form.fields.forEach((f, i) => {
    const id = `field-${i}`;
    const common = { id, autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off' };
    const row = el(doc, 'div', { class: 'field' }, el(doc, 'label', { for: id }, f.name));
    if (f.concealed) {
      const field = el(doc, 'input', { ...common, type: 'password' });
      const toggle = el(doc, 'button', { type: 'button', 'aria-controls': id, 'aria-pressed': 'false' }, messages.show);
      toggle.setAttribute('aria-label', `${f.name}: ${messages.show}`);
      toggle.addEventListener('click', () => {
        const shown = field.type === 'text';
        field.type = shown ? 'password' : 'text';
        toggle.setAttribute('aria-pressed', String(!shown));
        toggle.textContent = shown ? messages.show : messages.hide;
      });
      row.append(el(doc, 'span', { class: 'secret' }, field, toggle));
      inputs.push(field);
    } else {
      const field = el(doc, 'textarea', { ...common, rows: '2' });
      row.append(field);
      inputs.push(field);
    }
    form.append(row);
  });
  const send = el(doc, 'button', { type: 'submit' }, messages.send);
  form.append(send);
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    send.disabled = true;
    alert.textContent = '';
    status.textContent = messages.sending;
    const values = inputs.map((x) => x.value);
    void sealValues(deps.subtle, link, opened, values)
      .then(({ enc, ct }) => submitRequest(deps.fetch, deps.origin, link.id, opened.keys.access, enc, ct, opened.code))
      .then(() => {
        for (const x of inputs) {
          x.value = '';
        }
        form.remove();
        status.textContent = '';
        alert.before(el(doc, 'p', { class: 'done' }, messages.sent));
      }, (e: unknown) => {
        if (e instanceof FetchError && e.failure === 'code') {
          // the code of the open expired (60 minutes) or was used: only a new code helps
          status.textContent = '';
          alert.textContent = messages.errors.codeExpired;
          form.remove();
          return;
        }
        fail(e, () => { send.disabled = false; }, () => { form.remove(); });
      });
  });
  return [el(doc, 'h1', {}, messages.heading), el(doc, 'h2', {}, messages.purpose),
    el(doc, 'p', { class: 'purpose' }, opened.form.purpose),
    el(doc, 'p', { class: 'meta' }, messages.validity(until, opened.terms.maxSubmissions)),
    el(doc, 'p', {}, messages.verify), form, status, alert];
}
