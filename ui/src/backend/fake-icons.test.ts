import { describe, expect, it } from 'vitest';
import { decodeBase64 } from '../components/SiteIcon';
import { fakeIconHost, FakeIcons, samplePng, type IconItem } from './fake-icons';
import { BackendError, errorCode } from './types';

const items: IconItem[] = [
  { id: 'a', urls: ['https://git.example.org/login'] },
  { id: 'b', urls: ['ssh://host', 'shop.example.com:8443/cart'] },
  { id: 'c', urls: [] },
  { id: 'd', urls: ['https://git.example.org'] },
];

describe('fakeIconHost', () => {
  it('keeps only the host of http(s) URLs', () => {
    expect(fakeIconHost('https://user:pw@Git.Example.org:8006/x?y#z')).toBe('git.example.org');
    expect(fakeIconHost('http://router.example')).toBe('router.example');
    expect(fakeIconHost('example.org/path')).toBe('example.org');
    expect(fakeIconHost('androidapp://com.example')).toBeNull();
    expect(fakeIconHost('https://exa mple.org')).toBeNull();
  });
});

describe('samplePng', () => {
  it('is a deterministic 64 × 64 PNG per host', () => {
    const png = decodeBase64(samplePng('git.example.org')) as Uint8Array;
    expect(Array.from(png.slice(0, 8))).toEqual([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const view = new DataView(png.buffer);
    expect(new TextDecoder().decode(png.slice(12, 16))).toBe('IHDR');
    expect([view.getUint32(16), view.getUint32(20)]).toEqual([64, 64]);
    expect(new TextDecoder().decode(png.slice(-8, -4))).toBe('IEND');
    expect(samplePng('git.example.org')).toBe(samplePng('git.example.org'));
    expect(samplePng('git.example.org')).not.toBe(samplePng('shop.example.com'));
  });
});

describe('FakeIcons', () => {
  it('is off by default and has no icons then', async () => {
    const icons = new FakeIcons(() => items);
    expect(await icons.getSettings()).toEqual({ enabled: false, service: '' });
    expect(await icons.refresh()).toBe(0);
    expect(await icons.getItemIcons(['a', 'b'])).toEqual({});
    expect(icons.refreshes).toBe(1);
  });

  it('accepts only an https origin', async () => {
    const icons = new FakeIcons(() => items);
    for (const service of ['', 'http://icons.example.org', 'https://icons.example.org/path', 'icons.example.org']) {
      const error = await icons.setSettings({ enabled: true, service }).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(BackendError);
      expect(errorCode(error)).toBe('invalid');
    }
    await icons.setSettings({ enabled: true, service: 'https://Icons.Example.org:8443' });
    expect(await icons.getSettings()).toEqual({ enabled: true, service: 'https://icons.example.org:8443' });
  });

  it('fetches each host once, returns icons of the asked items and forgets them when switched off', async () => {
    const icons = new FakeIcons(() => items, { enabled: true, service: 'https://icons.example.org' });
    expect(await icons.getItemIcons(['a'])).toEqual({});
    expect(await icons.refresh()).toBe(2);
    expect(await icons.refresh()).toBe(0);
    const map = await icons.getItemIcons(['a', 'b', 'c', 'unknown']);
    expect(Object.keys(map).sort()).toEqual(['a', 'b']);
    expect(map['a']).toBe(samplePng('git.example.org'));
    expect(map['b']).toBe(samplePng('shop.example.com'));
    await icons.setSettings({ enabled: false, service: 'https://ignored.example.org' });
    expect(await icons.getSettings()).toEqual({ enabled: false, service: '' });
    await icons.setSettings({ enabled: true, service: 'https://icons.example.org' });
    expect(await icons.getItemIcons(['a', 'b'])).toEqual({});
  });

  it('fails the next call on request', async () => {
    const icons = new FakeIcons(() => items);
    icons.failNext('refresh', 'unavailable');
    await expect(icons.refresh()).rejects.toBeInstanceOf(BackendError);
    expect(await icons.refresh()).toBe(0);
  });
});
