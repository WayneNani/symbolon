/**
 * The submitter page (spec/18 §8): parse the fragment and remove it from the address bar, wait for the click
 * (RL-17), derive the keys, fetch terms and form, check them against the link (18 §4: terms, CAEAD-GCM, pin, form,
 * key), render one input per field with text nodes only (RL-19), and on "Senden" seal the values to the
 * requester's key (18 §6) and submit them once. A link with email (18 §10.6) first asks the server to mail a code to
 * the address the requester sealed; the code opens the request and goes with the submission.
 */
import { FetchError } from '../api';
import { caeadGcmOpen, concat, label } from '../crypto';
import { common, el, run, until, type Deps, type FormError, type Ui } from '../form';
import { openRequest, sendRequestCode, submitRequest } from './api';
import { checkPublicKey, seal } from './hpke';
import { checkPin, deriveKeys, type Keys } from './keys';
import { maxBlob, parseForm, parseFragment, parseTerms, RequestError, type Form, type Link,
  type Terms } from './link';
import { encodePayload } from './payload';

export type { Deps };

export const messages = {
  ...common,
  heading: 'Anfrage',
  intro: 'Jemand bittet dich mit Symbolon, Zugangsdaten oder ein anderes Geheimnis zu schicken. Was du eingibst, ' +
    'wird in deinem Browser verschlüsselt: Nur die Person, die dir diesen Link geschickt hat, kann es lesen. Der ' +
    'Server speichert es nur verschlüsselt.',
  open: 'Anfrage öffnen',
  mailHint: 'Die Person möchte, dass du deine E-Mail-Adresse bestätigst. Dafür bekommst du einen Code an die ' +
    'Adresse, die sie angegeben hat.',
  working: 'Wird geprüft …',
  purpose: 'Worum es geht',
  verify: 'Prüfe, ob du diese Anfrage erwartet hast. Wenn nicht, frag bei der Person auf einem anderen Weg nach, ' +
    'bevor du etwas sendest. Erst mit „Senden“ verlässt etwas deinen Browser.',
  show: 'Anzeigen',
  send: 'Senden',
  sending: 'Wird verschlüsselt und gesendet …',
  sent: 'Gesendet. Nur die Person, die dich gefragt hat, kann es lesen. Du kannst diese Seite jetzt schließen.',
  validity: (until: string, n: number) =>
    `Offen bis ${until}, höchstens ${n} ${n === 1 ? 'Einreichung' : 'Einreichungen'}.`,
  errors: {
    ...common.errors,
    gone: 'Diese Anfrage ist abgelaufen, wurde schon so oft beantwortet wie erlaubt oder wurde widerrufen.',
    codeExpired: 'Die Bestätigung ist abgelaufen. Öffne den Link noch einmal und fordere einen neuen Code an.',
    tampered: 'Die Anfrage wurde verändert oder das Passwort ist falsch. Sende nichts und frag bei der Person nach.',
    payload: 'Die Eingaben sind zu lang. Kürze sie und versuche es noch einmal.',
  },
} as const;

/** An opened request: what the page checked and needs for the submission (code: "" without email). */
export interface Opened {
  keys: Keys;
  terms: Terms;
  form: Form;
  code: string;
}

/** open fetches and checks terms and form with derived keys and, for a link with email, the mailed code. */
export async function open(deps: Deps, link: Link, keys: Keys, code: string): Promise<Opened> {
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

/** sealValues encodes and seals the values for the opened request (18 §6); scalar fixes the ephemeral key (tests). */
export async function sealValues(subtle: SubtleCrypto, link: Link, opened: Opened, values: string[],
  scalar?: Uint8Array<ArrayBuffer>): Promise<{ enc: Uint8Array<ArrayBuffer>; ct: Uint8Array<ArrayBuffer> }> {
  const payload = encodePayload(values, opened.form.fields.length);
  return seal(subtle, opened.form.pk, concat(label('request'), link.id), link.pin, payload, scalar);
}

/** explain keeps the form after a password or values that do not fit; everything else was tampered with. */
function explain(e: unknown): FormError {
  if (e instanceof RequestError && (e.failure === 'password' || e.failure === 'payload')) {
    return { text: messages.errors[e.failure], retry: true };
  }
  return { text: messages.errors.tampered, retry: false };
}

/** start renders the page into root. */
export function start(root: HTMLElement, deps: Deps): void {
  run(root, deps, {
    heading: messages.heading, intro: [messages.intro], mailHint: messages.mailHint, working: messages.working,
    gone: messages.errors.gone,
    parse: parseFragment,
    openLabel: () => messages.open,
    derive: (link, password) => deriveKeys(deps.subtle, link, password),
    sendCode: (link, keys) => sendRequestCode(deps.fetch, deps.origin, link.id, keys.access, keys.mail),
    open: (link, keys, code) => open(deps, link, keys, code),
    explain,
    render: (doc, link, opened, ui) => renderForm(doc, deps, link, opened, ui),
  });
}

function renderForm(doc: Document, deps: Deps, link: Link, opened: Opened,
  { status, alert, fail }: Ui): Node[] {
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
    el(doc, 'p', { class: 'meta' }, messages.validity(until(opened.terms.expires), opened.terms.maxSubmissions)),
    el(doc, 'p', {}, messages.verify), form, status, alert];
}
