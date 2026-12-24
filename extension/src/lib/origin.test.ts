import { describe, expect, it } from 'vitest';
import { siteOf } from './origin';

describe('siteOf', () => {
  it.each([
    ['https://login.example.org/path?q#f', { origin: 'https://login.example.org', host: 'login.example.org', insecure: false, idn: false }],
    ['http://192.0.2.1:8080/', { origin: 'http://192.0.2.1:8080', host: '192.0.2.1', insecure: true, idn: false }],
    // Look-alike and internationalised names arrive as punycode: the exact origin goes to the app, the popup warns.
    ['https://xn--pple-43d.com/', { origin: 'https://xn--pple-43d.com', host: 'xn--pple-43d.com', insecure: false, idn: true }],
    ['https://аpple.com/', { origin: 'https://xn--pple-43d.com', host: 'xn--pple-43d.com', insecure: false, idn: true }],
    // User info never becomes part of the origin.
    ['https://bank.example@evil.example/', { origin: 'https://evil.example', host: 'evil.example', insecure: false, idn: false }],
  ])('%s', (url, want) => {
    expect(siteOf(url)).toEqual(want);
  });

  it('takes hosts of up to 253 characters', () => {
    const host = (last: number): string => [...Array.from({ length: 3 }, () => 'a'.repeat(63)), 'b'.repeat(last)].join('.');
    expect(siteOf(`https://${host(61)}/`)?.host).toHaveLength(253);
    expect(siteOf(`https://${host(62)}/`)).toBeNull();
  });

  it.each([undefined, 'not a url', 'file:///etc/passwd', 'data:text/html,x', 'about:blank', 'chrome-extension://abc/popup.html',
    'https://[::1]/', 'ftp://example.org/', `https://${'a'.repeat(250)}.org/`])('refuses %s', (url) => {
    expect(siteOf(url)).toBeNull();
  });
});
