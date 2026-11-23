/** The content script's answers to the background (spec/14 BX-21, BX-22, BX-26, BX-27). */
import type { ContentRequest, FormInfo } from '../background/api';
import { captured, detect, fill, fillCode, type Layout } from './forms';

/** Answers one message of the background for the top frame of a page whose origin is pageOrigin. */
export function answer(doc: Document, layout: Layout, pageOrigin: string, m: ContentRequest): unknown {
  switch (m.kind) {
    case 'detect': {
      const d = detect(doc, layout);
      const info: FormInfo = { password: d.password !== null, username: d.username !== null, otp: d.otp !== null, target: d.target, blocked: d.blocked };
      return info;
    }
    case 'fill':
      return fill(doc, layout, pageOrigin, m.origin, { username: m.username, password: m.password }, m.allowTarget);
    case 'fill-code':
      return fillCode(doc, layout, pageOrigin, m.origin, m.code);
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

/** Watches submits of forms with a password and reports their values (BX-27). */
export function watchSubmits(doc: Document, layout: Layout, report: (values: { username: string; password: string }) => void): void {
  doc.addEventListener(
    'submit',
    (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) {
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
