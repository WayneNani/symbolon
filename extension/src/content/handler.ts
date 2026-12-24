/** The content script's answers to the background (spec/14 BX-21, BX-22, BX-26, BX-27). */
import type { ContentRequest, FormInfo } from '../background/api';
import { captured, detect, fill, fillCode, type Layout } from './forms';

/**
 * The origin the content script acts for (BX-21): the document's own origin (self.origin), and only if it is the
 * tuple origin of its URL (location.origin). A sandboxed document (CSP `sandbox`, an iframe sandbox) has an opaque
 * origin, serialised "null", while its URL, location.origin and the tab's URL still name the site: filling there
 * would hand the site's login to content the site itself isolated. null: do nothing.
 */
export function documentOrigin(selfOrigin: string, urlOrigin: string): string | null {
  if (selfOrigin === 'null' || selfOrigin !== urlOrigin) {
    return null;
  }
  return selfOrigin;
}

/** documentOrigin of a window: the content script passes its own. */
export function windowOrigin(w: Pick<Window, 'origin' | 'location'>): string | null {
  return documentOrigin(w.origin, w.location.origin);
}

/** What detect answers in a document without an origin of its own: no fields, blocked. */
const refused: FormInfo = { password: false, username: false, otp: false, target: null, blocked: true, code: { target: null, blocked: true } };

/**
 * Answers one message of the background for the top frame of a page whose origin is pageOrigin (documentOrigin;
 * null refuses detect, fill, code and read).
 */
export function answer(doc: Document, layout: Layout, pageOrigin: string | null, m: ContentRequest): unknown {
  if (pageOrigin === null) {
    return m.kind === 'detect' ? refused : m.kind === 'read' ? null : 'origin';
  }
  switch (m.kind) {
    case 'detect': {
      const d = detect(doc, layout);
      const info: FormInfo = { password: d.password !== null, username: d.username !== null, otp: d.otp !== null, target: d.target, blocked: d.blocked, code: d.code };
      return info;
    }
    case 'fill':
      return fill(doc, layout, pageOrigin, m.origin, { username: m.username, password: m.password }, m.allowTarget);
    case 'fill-code':
      return fillCode(doc, layout, pageOrigin, m.origin, m.code, m.allowTarget);
    case 'read': {
      if (pageOrigin !== m.origin) {
        return null;
      }
      const d = detect(doc, layout);
      if (d.password === null || d.password.value === '') {
        return null;
      }
      return { username: d.username?.value ?? '', password: d.password.value };
    }
  }
}

/**
 * Watches submits of forms with a password and reports their values (BX-27); nothing while origin() is null (a
 * sandboxed document, BX-21).
 */
export function watchSubmits(doc: Document, layout: Layout, origin: () => string | null,
  report: (values: { username: string; password: string }) => void): void {
  doc.addEventListener(
    'submit',
    (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement) || origin() === null) {
        return;
      }
      const values = captured(form, layout);
      if (values !== null) {
        report(values);
      }
    },
    true,
  );
}
