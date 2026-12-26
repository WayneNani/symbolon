/**
 * The recipient page (spec/08 §6): parse the fragment and remove it from the address bar, wait for the recipient's
 * click (SL-17), derive the keys, fetch once, check meta and ciphertext (SL-8, SL-9) and render the content with
 * text nodes only (SL-19). Concealed values enter the DOM only after "Anzeigen" and leave it on "Verbergen". A link
 * with email (spec/18 §10.6) first asks the server to mail a code to the address the sender sealed and opens with
 * the code the recipient types; the page never sees the address.
 */
import { openShare, sendShareCode } from './api';
import { caeadGcmOpen, deriveKeys, type Keys } from './crypto';
import { common, el, run, until, type Deps as FormDeps } from './form';
import { parseContent, parseFragment, parseMeta, ShareError, type Content, type Link, type Meta } from './link';

export interface Deps extends FormDeps {
  copy: (text: string) => Promise<void>;
}

export const messages = {
  ...common,
  heading: 'Geschützter Inhalt',
  intro: 'Jemand hat dir mit Symbolon einen geschützten Inhalt geschickt. Er wird erst in deinem Browser ' +
    'entschlüsselt; der Server kann ihn nicht lesen.',
  limited: 'Der Link lässt sich nur begrenzt oft öffnen. Öffne ihn erst, wenn du den Inhalt brauchst.',
  show: 'Inhalt anzeigen',
  open: 'Öffnen',
  mailHint: 'Der Absender möchte, dass du deine E-Mail-Adresse bestätigst. Dafür bekommst du einen Code an die ' +
    'Adresse, die er angegeben hat.',
  working: 'Wird entschlüsselt …',
  untitled: 'Geteilter Inhalt',
  save: 'Speichere jetzt, was du brauchst: Der Link funktioniert vielleicht kein zweites Mal.',
  reveal: 'Anzeigen',
  copy: 'Kopieren',
  copied: 'Kopiert.',
  copyFailed: 'Kopieren war nicht möglich.',
  hidden: 'verborgen',
  validity: (until: string, views: number) =>
    `Gültig bis ${until}, höchstens ${views} ${views === 1 ? 'Abruf' : 'Abrufe'}.`,
  errors: {
    ...common.errors,
    gone: 'Dieser Link ist abgelaufen, wurde schon so oft wie erlaubt geöffnet oder wurde widerrufen.',
    tampered: 'Der Inhalt wurde verändert oder das Passwort ist falsch. Vertraue diesem Inhalt nicht und frag ' +
      'beim Absender nach.',
  },
} as const;

/** An opened share: what the page checked and shows. */
export interface Opened {
  content: Content;
  meta: Meta;
}

/** open fetches and checks the share with derived keys and, for a link with email, the mailed code. */
export async function open(deps: Deps, link: Link, keys: Keys, code: string): Promise<Opened> {
  const { meta, blob } = await openShare(deps.fetch, deps.origin, link.id, keys.access, code);
  const m = parseMeta(meta, link);
  const pt = await caeadGcmOpen(deps.subtle, keys.enc, 'share', meta, blob);
  return { content: parseContent(pt), meta: m };
}

/** start renders the page into root. */
export function start(root: HTMLElement, deps: Deps): void {
  run(root, deps, {
    heading: messages.heading, intro: [messages.intro, messages.limited], mailHint: messages.mailHint,
    working: messages.working, gone: messages.errors.gone,
    parse: parseFragment,
    openLabel: (link) => link.password && link.email !== true ? messages.open : messages.show,
    derive: (link, password) => deriveKeys(deps.subtle, link, password),
    sendCode: (link, keys) => sendShareCode(deps.fetch, deps.origin, link.id, keys.access, keys.mail),
    open: (link, keys, code) => open(deps, link, keys, code),
    explain: (e) => e instanceof ShareError && e.failure === 'password'
      ? { text: messages.errors.password, retry: true } : { text: messages.errors.tampered, retry: false },
    render: (doc, _, opened, ui) => renderContent(doc, deps, opened, ui.status),
  });
}

function renderContent(doc: Document, deps: Deps, { content, meta }: Opened, status: HTMLElement): Node[] {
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
  return [el(doc, 'h1', {}, content.title || messages.untitled), el(doc, 'p', { class: 'meta' },
    messages.validity(until(meta.expires), meta.maxViews)), list, el(doc, 'p', {}, messages.save), status];
}
