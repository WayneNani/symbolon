import type { IconBackend, IconSettings } from './icon-types';
import { BackendError, type BackendErrorCode } from './types';

/** What the fake needs of an item: its id and its URLs (spec/19 IC-1 reads nothing else). */
export interface IconItem {
  id: string;
  urls: readonly string[];
}

/** The icon service origin the fake accepts: https://host[:port], nothing else (IC-5). */
const ORIGIN = /^https:\/\/[a-z0-9-]+(\.[a-z0-9-]+)*(:[0-9]{1,5})?$/i;
const WEB_SCHEMES = new Set(['https:', 'http:']);
const OFF: IconSettings = { enabled: false, service: '' };

/**
 * The host of an item URL, simplified from IC-1 for the fake: a URL without "://" is read as https, only http(s)
 * has a host. The real backend applies all of IC-1 and IC-2 (no internal names, no IP literals).
 */
export function fakeIconHost(url: string): string | null {
  try {
    const parsed = new URL(url.includes('://') ? url : `https://${url}`);
    return WEB_SCHEMES.has(parsed.protocol) ? parsed.hostname : null;
  } catch {
    return null;
  }
}

/**
 * In-memory IconBackend for tests and the preview. It never talks to the network: `refresh` "fetches" a generated
 * 64 × 64 PNG (a white disc on a colour derived from the host) for every host without a cached icon.
 */
export class FakeIcons implements IconBackend {
  /** Number of refresh calls, for tests. */
  refreshes = 0;
  private settings: IconSettings;
  private readonly cache = new Map<string, string>();
  private readonly failures = new Map<keyof IconBackend, BackendErrorCode>();

  constructor(
    private readonly items: () => readonly IconItem[],
    settings: IconSettings = OFF,
  ) {
    this.settings = { ...settings };
  }

  /** Test hook: the next call of `method` rejects with `code`. */
  failNext(method: keyof IconBackend, code: BackendErrorCode): void {
    this.failures.set(method, code);
  }

  getSettings(): Promise<IconSettings> {
    return this.run('getSettings', () => ({ ...this.settings }));
  }

  setSettings(settings: IconSettings): Promise<void> {
    return this.run('setSettings', () => {
      if (!settings.enabled) {
        this.settings = OFF;
        this.cache.clear();
        return;
      }
      if (!ORIGIN.test(settings.service)) {
        throw new BackendError('invalid');
      }
      this.settings = { enabled: true, service: settings.service.toLowerCase() };
    });
  }

  getItemIcons(itemIds: string[]): Promise<Record<string, string>> {
    return this.run('getItemIcons', () => {
      const icons: Record<string, string> = {};
      const wanted = new Set(itemIds);
      for (const item of this.items()) {
        const png = wanted.has(item.id) ? this.cache.get(this.hostOf(item)) : undefined;
        if (png !== undefined) {
          icons[item.id] = png;
        }
      }
      return icons;
    });
  }

  refresh(): Promise<number> {
    this.refreshes++;
    return this.run('refresh', () => {
      if (!this.settings.enabled) {
        return 0;
      }
      const hosts = new Set(this.items().map((item) => this.hostOf(item)));
      hosts.delete('');
      let fetched = 0;
      for (const host of hosts) {
        if (!this.cache.has(host)) {
          this.cache.set(host, samplePng(host));
          fetched++;
        }
      }
      return fetched;
    });
  }

  /** The icon host of an item's first URL that has one, "" for none. */
  private hostOf(item: IconItem): string {
    for (const url of item.urls) {
      const host = fakeIconHost(url);
      if (host !== null) {
        return host;
      }
    }
    return '';
  }

  private run<T>(method: keyof IconBackend, body: () => T): Promise<T> {
    const failure = this.failures.get(method);
    if (failure !== undefined) {
      this.failures.delete(method);
      return Promise.reject(new BackendError(failure));
    }
    // A BackendError thrown by `body` rejects the promise.
    return new Promise<T>((resolve) => {
      resolve(body());
    });
  }
}

const SIZE = 64;
const COLOURS: readonly (readonly [number, number, number])[] = [
  [37, 99, 235],
  [234, 88, 12],
  [124, 58, 237],
  [22, 163, 74],
  [202, 138, 4],
  [13, 148, 136],
];

/** A deterministic 64 × 64 RGBA PNG for a host, base64-encoded like the backend's icons (IC-10, IC-12). */
export function samplePng(host: string): string {
  let hash = 2166136261;
  for (const char of host) {
    hash = Math.imul(hash ^ (char.codePointAt(0) as number), 16777619) >>> 0;
  }
  const [r, g, b] = COLOURS[hash % COLOURS.length] as readonly [number, number, number];
  const raw = new Uint8Array(SIZE * (1 + SIZE * 4));
  for (let y = 0; y < SIZE; y++) {
    const row = y * (1 + SIZE * 4); // filter byte 0 (none) at the start of each row
    for (let x = 0; x < SIZE; x++) {
      const disc = (x - 31.5) ** 2 + (y - 31.5) ** 2 < 18 ** 2;
      raw.set(disc ? [255, 255, 255, 255] : [r, g, b, 255], row + 1 + x * 4);
    }
  }
  const header = new Uint8Array(13);
  const view = new DataView(header.buffer);
  view.setUint32(0, SIZE);
  view.setUint32(4, SIZE);
  header.set([8, 6, 0, 0, 0], 8); // bit depth 8, RGBA, deflate, adaptive filtering, no interlace
  const png = concat([
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', header),
    chunk('IDAT', zlibStored(raw)),
    chunk('IEND', new Uint8Array(0)),
  ]);
  let binary = '';
  for (const byte of png) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/** A zlib stream with one stored (uncompressed) deflate block; `data` is below 64 KiB. */
function zlibStored(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(2 + 5 + data.length + 4);
  const view = new DataView(out.buffer);
  out.set([0x78, 0x01, 0x01], 0); // zlib header, final stored block
  view.setUint16(3, data.length, true);
  view.setUint16(5, ~data.length & 0xffff, true);
  out.set(data, 7);
  let a = 1;
  let b = 0;
  for (const byte of data) {
    a = (a + byte) % 65521;
    b = (b + a) % 65521;
  }
  view.setUint32(7 + data.length, ((b << 16) | a) >>> 0);
  return out;
}

function chunk(type: string, data: Uint8Array): Uint8Array {
  const body = concat([new TextEncoder().encode(type), data]);
  const out = new Uint8Array(4 + body.length + 4);
  const view = new DataView(out.buffer);
  view.setUint32(0, data.length);
  out.set(body, 4);
  view.setUint32(4 + body.length, crc32(body));
  return out;
}

function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let k = 0; k < 8; k++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
