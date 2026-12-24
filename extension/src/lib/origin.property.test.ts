import { describe, expect, it } from 'vitest';
import { fc, scaled } from '../test/property';
import { siteOf } from './origin';

const label = fc.stringMatching(/^[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?$/).filter((l) => !l.startsWith('xn--') && l[2] !== '-');
// The last label has a letter, so the browser does not read the host as an IPv4 address.
const host = fc.tuple(fc.array(label, { minLength: 1, maxLength: 3 }), fc.stringMatching(/^[a-z]{2,8}$/)).map(([l, tld]) => [...l, tld].join('.'));
const scheme = fc.constantFrom('https', 'http');
const port = fc.option(fc.integer({ min: 1, max: 65535 }), { nil: null });
const site = fc.record({ scheme, host, port });
const defaultPort = { https: 443, http: 80 } as const;

function originOf(s: { scheme: 'https' | 'http'; host: string; port: number | null }): string {
  return `${s.scheme}://${s.host}${s.port === null || s.port === defaultPort[s.scheme] ? '' : `:${String(s.port)}`}`;
}

describe('siteOf (properties)', () => {
  it('names exactly the scheme, host and port, whatever else the URL contains', () => {
    const word = fc.stringMatching(/^[a-zA-Z0-9.:_~-]{0,12}$/);
    const other = host;
    fc.assert(
      fc.property(site, fc.option(fc.tuple(other, word)), fc.array(fc.oneof(word, other), { maxLength: 3 }), other, other, (s, user, path, query, hash) => {
        const at = user === null ? '' : `${user[0]}:${encodeURIComponent(user[1])}@`;
        const portText = s.port === null ? '' : `:${String(s.port)}`;
        const url = `${s.scheme}://${at}${s.host}${portText}/${path.join('/')}?u=https://${query}/#@${hash}`;
        expect(siteOf(url)).toEqual({ origin: originOf(s), host: s.host, insecure: s.scheme === 'http', idn: false });
      }),
    );
  });

  it('gives two sites the same origin only if scheme, host and port are the same', () => {
    // Neighbours of a site: a subdomain, a suffix, another scheme or port. None of them may match it.
    const neighbour = fc.constantFrom('sub', 'suffix', 'scheme', 'port', 'prefix');
    fc.assert(
      fc.property(site, neighbour, label, fc.integer({ min: 1, max: 65535 }), (s, kind, l, p) => {
        const other = {
          sub: { ...s, host: `${l}.${s.host}` },
          suffix: { ...s, host: `${s.host}.${l}.example` },
          prefix: { ...s, host: `${l}${s.host}` },
          scheme: { ...s, scheme: s.scheme === 'https' ? ('http' as const) : ('https' as const) },
          port: { ...s, port: p },
        }[kind];
        const same = kind === 'port' && (s.port ?? defaultPort[s.scheme]) === p;
        expect(siteOf(`${originOf(other)}/`)?.origin === siteOf(`${originOf(s)}/`)?.origin).toBe(same);
      }),
    );
  });

  it('shows internationalised names as punycode and marks them', () => {
    // Letters that IDNA keeps as they are: Cyrillic and Greek small letters.
    const foreign = fc.array(fc.constantFrom(...Array.from('абвгдежзиклмнопрстуαβγδεζηθικλμν')), { minLength: 1, maxLength: 8 }).map((c) => c.join(''));
    fc.assert(
      fc.property(foreign, host, fc.boolean(), (name, h, upper) => {
        const s = siteOf(`https://${upper ? name.toUpperCase() : name}.${h}/`);
        expect(s?.idn).toBe(true);
        expect(s?.host).toMatch(/^xn--[a-z0-9-]+\./);
        expect(s?.host.endsWith(`.${h}`)).toBe(true);
        expect(s?.origin).toBe(`https://${s?.host ?? ''}`);
      }),
    );
  });

  it('never throws, and whatever it accepts is a plain web origin that means the same again', () => {
    const odd = fc.oneof(
      fc.string({ unit: 'binary' }),
      fc.webUrl({ withFragments: true, withQueryParameters: true, authoritySettings: { withIPv4Extended: true, withIPv6: true, withUserInfo: true, withPort: true } }),
      fc.tuple(fc.constantFrom('https:', 'http:', 'file:', 'data:', 'ftp:', 'about:', 'blob:https:', 'view-source:https:', 'chrome-extension:', 'ws:'),
        fc.constantFrom('', '/', '//', '\\\\'), fc.string()).map((p) => p.join('')),
    );
    fc.assert(
      fc.property(odd, (url) => {
        const s = siteOf(url);
        if (s === null) {
          return;
        }
        expect(s.origin).toMatch(/^https?:\/\/[a-z0-9.-]+(:[0-9]+)?$/);
        expect(s.origin.startsWith('http://')).toBe(s.insecure);
        expect(new URL(url).origin).toBe(s.origin);
        expect(siteOf(s.origin)).toEqual(s);
      }),
      scaled(3),
    );
  });

  it('refuses every other scheme and every host that is no ASCII name', () => {
    fc.assert(
      fc.property(fc.constantFrom('file', 'ftp', 'ws', 'wss', 'chrome-extension', 'moz-extension', 'data', 'blob'), host, (s, h) => {
        expect(siteOf(`${s}://${h}/`)).toBeNull();
      }),
    );
    fc.assert(
      fc.property(scheme, fc.oneof(fc.ipV6().map((a) => `[${a}]`), fc.tuple(label, host).map(([l, h]) => `${l}_x.${h}`), host.map((h) => `${h}.`)), (s, h) => {
        expect(siteOf(`${s}://${h}/`)).toBeNull();
      }),
    );
  });
});
