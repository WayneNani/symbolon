/**
 * Form detection and filling in the top frame of a page (spec/14 BX-21, BX-22, BX-26). Pure functions over a
 * document and a layout, so the corpus tests run them in jsdom with a fake layout. No secret is kept: fill writes
 * the values and returns.
 */

/** Geometry of the page: the box of an element and the element at a point (real layout in the browser). */
export interface Layout {
  rect(el: Element): { x: number; y: number; width: number; height: number };
  hit(x: number, y: number): Element | null;
  style(el: Element): { display: string; visibility: string; opacity: string; contentVisibility: string };
  viewport(): { width: number; height: number };
}

/** The layout of a live document. */
export function liveLayout(win: Window): Layout {
  return {
    rect: (el) => el.getBoundingClientRect(),
    hit: (x, y) => win.document.elementFromPoint(x, y),
    style: (el) => {
      const s = win.getComputedStyle(el);
      return { display: s.display, visibility: s.visibility, opacity: s.opacity, contentVisibility: s.getPropertyValue('content-visibility') };
    },
    viewport: () => ({ width: win.document.documentElement.scrollWidth, height: win.document.documentElement.scrollHeight }),
  };
}

const minSize = 4;
const textTypes = ['text', 'email', 'tel', ''];

/** Whether a field may be filled (BX-21): connected, enabled, writable, rendered, big enough, inside the page, not covered. */
export function fillable(el: HTMLInputElement, layout: Layout): boolean {
  if (!el.isConnected || el.disabled || el.readOnly || el.type === 'hidden') {
    return false;
  }
  for (let n: Element | null = el; n !== null; n = n.parentElement) {
    if (n.hasAttribute('hidden') || n.hasAttribute('inert')) {
      return false;
    }
    const s = layout.style(n);
    if (s.display === 'none' || s.visibility === 'hidden' || s.visibility === 'collapse' || s.contentVisibility === 'hidden') {
      return false;
    }
    if (s.opacity !== '' && Number(s.opacity) < 0.1) {
      return false;
    }
  }
  const r = layout.rect(el);
  if (r.width < minSize || r.height < minSize) {
    return false;
  }
  const v = layout.viewport();
  if (r.x + r.width <= 0 || r.y + r.height <= 0 || r.x >= v.width || r.y >= v.height) {
    return false;
  }
  const top = layout.hit(r.x + r.width / 2, r.y + r.height / 2);
  return top !== null && (top === el || el.contains(top));
}

/** What the content script found in the top frame. */
export interface Detection {
  password: HTMLInputElement | null;
  username: HTMLInputElement | null;
  /** A form target of another origin than the page, which the user has to confirm (BX-22). */
  target: string | null;
  /** The form posts to javascript: or from https to http: never filled (BX-22). */
  blocked: boolean;
  /** A field for a one-time code. */
  otp: HTMLInputElement | null;
}

function inputs(root: ParentNode): HTMLInputElement[] {
  return Array.from(root.querySelectorAll('input'));
}

function isText(el: HTMLInputElement): boolean {
  return textTypes.includes(el.getAttribute('type')?.toLowerCase() ?? '');
}

/** Detects the login fields of a document (BX-21). */
export function detect(doc: Document, layout: Layout): Detection {
  const all = inputs(doc).filter((el) => fillable(el, layout));
  const passwords = all.filter((el) => el.type === 'password');
  const password = passwords.find((el) => el.autocomplete === 'current-password') ?? passwords[0] ?? null;
  const scope: HTMLInputElement[] = password?.form !== null && password?.form !== undefined ? all.filter((el) => el.form === password.form) : all;
  const username = pickUsername(scope, password);
  const otp =
    all.find((el) => el.autocomplete === 'one-time-code') ??
    all.find((el) => isText(el) && el.type !== 'email' && /(otp|totp|2fa|mfa|one.?time|token|code)/i.test(`${el.name} ${el.id}`)) ??
    null;
  const { target, blocked } = formTarget(doc, password ?? username);
  return { password, username, target, blocked, otp };
}

function pickUsername(scope: HTMLInputElement[], password: HTMLInputElement | null): HTMLInputElement | null {
  const named = scope.find((el) => el.autocomplete === 'username' || el.autocomplete === 'email');
  if (named !== undefined) {
    return named;
  }
  const texts = scope.filter((el) => isText(el));
  if (password === null) {
    return null;
  }
  const before = texts.filter((el) => (el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0);
  return before.at(-1) ?? null;
}

/**
 * The target of the field's form and its submitters (BX-22): the form's action and the formaction of every button
 * and input whose form owner is this form, wherever it is in the tree (the form attribute associates one from
 * outside; form.elements would miss image buttons). All foreign origins count: more than one is blocked (the popup
 * can confirm exactly one).
 */
function formTarget(doc: Document, field: HTMLInputElement | null): { target: string | null; blocked: boolean } {
  const form = field?.form ?? null;
  if (form === null) {
    return { target: null, blocked: false };
  }
  const page = new URL(doc.URL);
  const actions = [form.getAttribute('action') ?? ''];
  for (const el of Array.from((form.getRootNode() as ParentNode).querySelectorAll('button[formaction], input[formaction]'))) {
    if ((el as HTMLButtonElement | HTMLInputElement).form === form) {
      actions.push(el.getAttribute('formaction') ?? '');
    }
  }
  const foreign = new Set<string>();
  for (const raw of actions) {
    if (raw.trim() === '') {
      continue;
    }
    let u: URL;
    try {
      u = new URL(raw, doc.baseURI);
    } catch {
      return { target: null, blocked: true };
    }
    if (u.protocol === 'javascript' + ':') { // a script target (written split: the lint rule against such URLs)
      return { target: null, blocked: true };
    }
    if (page.protocol === 'https:' && u.protocol === 'http:') {
      return { target: null, blocked: true };
    }
    if (u.origin !== page.origin) {
      foreign.add(u.origin);
    }
  }
  if (foreign.size > 1) {
    return { target: null, blocked: true };
  }
  return { target: foreign.values().next().value ?? null, blocked: false };
}

/** Sets a value as the user would: through the input's own setter, then input and change events. */
export function setValue(el: HTMLInputElement, value: string): void {
  const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
  descriptor?.set?.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
}

export type FillResult = 'filled' | 'origin' | 'no-field' | 'blocked' | 'target';

/**
 * Fills a login (BX-26): only if the page's origin is still the one the app matched, only into fillable fields,
 * never into a blocked form, and into a form of another target only if the user confirmed exactly that target.
 */
export function fill(doc: Document, layout: Layout, pageOrigin: string, expected: string, login: { username: string; password: string },
  allowTarget: string | null): FillResult {
  if (pageOrigin !== expected) {
    return 'origin';
  }
  const d = detect(doc, layout);
  if (d.blocked) {
    return 'blocked';
  }
  if (d.target !== null && d.target !== allowTarget) {
    return 'target';
  }
  if (d.password === null && d.username === null) {
    return 'no-field';
  }
  if (d.username !== null && login.username !== '') {
    setValue(d.username, login.username);
  }
  if (d.password !== null) {
    setValue(d.password, login.password);
  }
  return 'filled';
}

/** Fills a one-time code into the code field or the focused text field. */
export function fillCode(doc: Document, layout: Layout, pageOrigin: string, expected: string, code: string): FillResult {
  if (pageOrigin !== expected) {
    return 'origin';
  }
  const active = doc.activeElement;
  const focused = active instanceof HTMLInputElement && isText(active) && fillable(active, layout) ? active : null;
  const field = detect(doc, layout).otp ?? focused;
  if (field === null) {
    return 'no-field';
  }
  setValue(field, code);
  return 'filled';
}

/** The values a submit sends: the password field of the form and its user name, null without a password. */
export function captured(form: HTMLFormElement, layout: Layout): { username: string; password: string } | null {
  const fields = inputs(form);
  const passwords = fields.filter((el) => el.type === 'password' && el.value !== '');
  const shown = passwords.filter((el) => fillable(el, layout));
  // A form with a new password and its confirmation sends the new one; a change form the last one.
  const password = (shown.length > 0 ? shown : passwords).at(-1) ?? null;
  if (password === null) {
    return null;
  }
  const username = pickUsername(fields.filter((el) => el.type !== 'password'), password);
  return { username: username?.value ?? '', password: password.value };
}
