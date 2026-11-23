/**
 * The origin of a page as a web target of spec/04 AF-1: https or http, an ASCII host (the browser serialises
 * internationalised names as punycode), an optional port. Anything else (file:, data:, about:, extension pages,
 * IPv6 literals, opaque origins) is no target: the extension does nothing there (spec/14 BX-21).
 */
export interface Site {
  /** scheme://host[:port], as the browser serialises it. */
  origin: string;
  host: string;
  /** An http page: the popup warns (BX-28). */
  insecure: boolean;
  /** The host has a punycode label (xn--): the popup says so (BX-28). */
  idn: boolean;
}

const label = /^[a-z0-9-]{1,63}$/;

export function siteOf(url: string | undefined): Site | null {
  if (url === undefined) {
    return null;
  }
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    return null;
  }
  const host = u.hostname;
  if (host.length > 253 || !host.split('.').every((l) => label.test(l))) {
    return null;
  }
  return { origin: u.origin, host, insecure: u.protocol === 'http:', idn: host.split('.').some((l) => l.startsWith('xn--')) };
}
