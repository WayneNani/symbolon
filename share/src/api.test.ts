import { describe, expect, it, vi } from 'vitest';
import { FetchError, openShare, openPath, type Fetch } from './api';

const id = new Uint8Array([1, 2]);
const access = new Uint8Array([3]);

function respond(status: number, body: string): Fetch {
  return vi.fn(() => Promise.resolve(new Response(body, { status })));
}

describe('openShare', () => {
  it('posts the Connect JSON request without credentials and decodes the answer', async () => {
    const fetchFn = respond(200, JSON.stringify({ meta: btoa('\x01\x02'), blob: btoa('\xff') }));
    const res = await openShare(fetchFn, 'https://vault.example.org', id, access);
    expect(res.meta).toEqual(new Uint8Array([1, 2]));
    expect(res.blob).toEqual(new Uint8Array([255]));
    const [url, init] = vi.mocked(fetchFn).mock.calls[0]!;
    expect(url).toBe('https://vault.example.org' + openPath);
    expect(init).toMatchObject({ method: 'POST', credentials: 'omit', cache: 'no-store', redirect: 'error',
      referrerPolicy: 'no-referrer', headers: { 'Content-Type': 'application/json', 'Connect-Protocol-Version': '1' } });
    expect(JSON.parse(init.body as string)).toEqual({ id: 'AQI=', access: 'Aw==' });
  });

  it.each([
    [403, 'denied'],
    [404, 'gone'],
    [429, 'limited'],
    [500, 'server'],
  ])('maps status %i to %s', async (status, failure) => {
    await expect(openShare(respond(status, '{}'), '', id, access)).rejects.toMatchObject({ failure });
  });

  it.each([
    ['not JSON', 'nope'],
    ['not an object', '1'],
    ['null', 'null'],
    ['meta missing', JSON.stringify({ blob: 'AA==' })],
    ['blob not base64', JSON.stringify({ meta: 'AA==', blob: '!!' })],
  ])('rejects a malformed answer: %s', async (_, body) => {
    await expect(openShare(respond(200, body), '', id, access)).rejects.toMatchObject({ failure: 'server' });
  });

  it('reports network failures', async () => {
    const fetchFn: Fetch = () => Promise.reject(new TypeError('offline'));
    await expect(openShare(fetchFn, '', id, access)).rejects.toThrow(FetchError);
  });
});
