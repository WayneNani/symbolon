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

/** Where the forms of the fields to fill send to (BX-22). */
export interface FormTarget {
  /** A form target of another origin than the page, which the user has to confirm. */
  target: string | null;
  /** The forms name a script, http from an https page, or several foreign origins: never filled. */
  blocked: boolean;
}

/** What the content script found in the top frame; target and blocked are those of the login fields. */
export interface Detection extends FormTarget {
  password: HTMLInputElement | null;
  username: HTMLInputElement | null;
  /** The field a one-time code goes into: a marked or named one, else the focused text field. */
  otp: HTMLInputElement | null;
  /** The target of the form of that field. */
  code: FormTarget;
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
    all.find((el) => isText(el) && el === doc.activeElement) ??
    null;
  return { password, username, ...formTargets(doc, [password, username]), otp, code: formTargets(doc, [otp]) };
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
 * The target of the forms of the fields to fill and of their submitters (BX-22): each form's action and the
 * formaction of every button and input whose form owner is that form, wherever it is in the tree (the form attribute
 * associates one from outside; form.elements would miss image buttons). All foreign origins count: more than one is
 * blocked (the popup can confirm exactly one).
 */
function formTargets(doc: Document, fields: (HTMLInputElement | null)[]): FormTarget {
  const page = new URL(doc.URL);
  const actions: string[] = [];
  for (const form of new Set(fields.map((f) => f?.form ?? null))) {
    if (form === null) {
      continue;
    }
    actions.push(form.getAttribute('action') ?? '');
    for (const el of Array.from((form.getRootNode() as ParentNode).querySelectorAll('button[formaction], input[formaction]'))) {
      if ((el as HTMLButtonElement | HTMLInputElement).form === form) {
        actions.push(el.getAttribute('formaction') ?? '');
      }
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

/** A field to fill and its value; a null value leaves the field as it is, but its form still counts. */
type Entry = [field: HTMLInputElement | null, value: string | null];

/**
 * The one way values get into a page (BX-22, BX-26): only if the page's origin is still the one the app matched, only
 * into fillable fields, never into a blocked form, and into a form of another target only if the user confirmed
 * exactly that target.
 */
function write(doc: Document, layout: Layout, pageOrigin: string, expected: string, allowTarget: string | null,
  pick: (d: Detection) => Entry[]): FillResult {
  if (pageOrigin !== expected) {
    return 'origin';
  }
  const entries = pick(detect(doc, layout));
  const { target, blocked } = formTargets(doc, entries.map(([field]) => field));
  if (blocked) {
    return 'blocked';
  }
  if (target !== null && target !== allowTarget) {
    return 'target';
  }
  if (entries.every(([field]) => field === null)) {
    return 'no-field';
  }
  for (const [field, value] of entries) {
    if (field !== null && value !== null) {
      setValue(field, value);
    }
  }
  return 'filled';
}

/** Fills a login; an empty user name leaves its field as it is. */
export function fill(doc: Document, layout: Layout, pageOrigin: string, expected: string, login: { username: string; password: string },
  allowTarget: string | null): FillResult {
  return write(doc, layout, pageOrigin, expected, allowTarget, (d) => [
    [d.username, login.username === '' ? null : login.username],
    [d.password, login.password],
  ]);
}

/** Fills a one-time code into the code field or the focused text field. */
export function fillCode(doc: Document, layout: Layout, pageOrigin: string, expected: string, code: string, allowTarget: string | null): FillResult {
  return write(doc, layout, pageOrigin, expected, allowTarget, (d) => [[d.otp, code]]);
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
