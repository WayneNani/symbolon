import { beforeEach, describe, expect, it } from 'vitest';
import { Hosts, permission, type HostApi, type Script } from './hosts';

const a = 'https://a.example.org/*';
const b = 'https://b.example.org/*';

/** The browser's lists. As in the browser, registering twice and updating nothing fail. */
class Browser implements HostApi {
  granted: string[] = [];
  scripts: Script[] = [];
  open = new Map([[1, a], [2, b], [3, a]]);
  ran: [number, string, string][] = [];
  refuse = 0;
  hosts = () => Promise.resolve(this.granted);
  registered = () => Promise.resolve(this.scripts);
  register = (s: Script[]) => {
    if (this.scripts.length > 0) {
      return Promise.reject(new Error('Duplicate script ID'));
    }
    return this.update(s);
  };
  update = (s: Script[]) => {
    this.scripts = s;
    return Promise.resolve();
  };
  unregister = () => this.update([]);
  tabs = (m: string[]) => Promise.resolve([...this.open].filter(([, url]) => m.length === 0 || m.includes(url)).map(([id]) => id));
  run = (tab: number, s: Script) => {
    if (tab === this.refuse) {
      return Promise.reject(new Error('Cannot access contents of the page'));
    }
    this.ran.push([tab, s.world, s.js.join()]);
    return Promise.resolve();
  };
}

let browser: Browser;
let hosts: Hosts;
beforeEach(() => {
  browser = new Browser();
  hosts = new Hosts(browser);
});

describe('BX-43: the scripts follow the hosts that the user switched on', () => {
  it('asks for exactly one host', () => {
    expect(permission('a.example.org')).toEqual({ origins: [a] });
  });

  it('runs nowhere without a host', async () => {
    await hosts.sync();
    expect(browser.scripts).toEqual([]);
  });

  it('registers, changes and removes them', async () => {
    browser.granted = [a];
    await hosts.sync();
    expect(browser.scripts).toEqual([
      { id: 'passkey-relay', matches: [a], js: ['passkey-relay.js'], runAt: 'document_start', world: 'ISOLATED' },
      { id: 'passkey-page', matches: [a], js: ['passkey-page.js'], runAt: 'document_start', world: 'MAIN' },
    ]);
    browser.granted = [a, b];
    await hosts.sync();
    expect(browser.scripts.map((s) => s.matches)).toEqual([[a, b], [a, b]]);
    browser.granted = [];
    await hosts.sync();
    expect(browser.scripts).toEqual([]);
  });

  it('counts only permissions for exactly one host, so that a host goes off beside one for all pages', async () => {
    browser.granted = ['https://*/*', 'https://*.example.org/*', '<all_urls>', a];
    expect([await hosts.on('a.example.org'), await hosts.on('b.example.org')]).toEqual([true, false]);
    await hosts.sync();
    expect(browser.scripts.map((s) => s.matches)).toEqual([[a], [a]]);
    browser.granted = ['https://*/*'];
    await hosts.added(['https://*/*']);
    expect(await hosts.on('a.example.org')).toBe(false);
    expect([browser.scripts, browser.ran]).toEqual([[], []]);
  });

  it('gives open pages of a new host the scripts at once, and only those', async () => {
    browser.granted = [a, b];
    browser.refuse = 1;
    await hosts.added([a]);
    expect(browser.ran).toEqual([[3, 'ISOLATED', 'passkey-relay.js'], [3, 'MAIN', 'passkey-page.js']]);
  });

  it('makes one change after the other, also after one that failed', async () => {
    browser.granted = [a];
    await Promise.all([hosts.sync(), hosts.added([a]), hosts.sync()]);
    expect(browser.scripts.map((s) => s.matches)).toEqual([[a], [a]]);
    const { update } = browser;
    browser.update = () => Promise.reject(new Error('once'));
    await expect(hosts.sync()).rejects.toThrow('once');
    browser.update = update;
    browser.granted = [b];
    await hosts.sync();
    expect(browser.scripts.map((s) => s.matches)).toEqual([[b], [b]]);
  });
});
