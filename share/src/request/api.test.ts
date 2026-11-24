import { describe, expect, it, vi } from 'vitest';
import { FetchError, type Fetch } from '../api';
import { openPath, openRequest, submitPath, submitRequest } from './api';

const id = new Uint8Array([1, 2]);
const access = new Uint8Array([3]);

function respond(status: number, body: string): Fetch {
  return vi.fn(() => Promise.resolve(new Response(body, { status })));
}

describe('openRequest', () => {
  it('posts the Connect JSON request without credentials and decodes the answer', async () => {
    const fetchFn = respond(200, JSON.stringify({ terms: btoa('\x01\x02'), blob: btoa('\xff') }));
    const res = await openRequest(fetchFn, 'https://vault.example.org', id, access);
    expect(res.terms).toEqual(new Uint8Array([1, 2]));
    expect(res.blob).toEqual(new Uint8Array([255]));
    const [url, init] = vi.mocked(fetchFn).mock.calls[0]!;
    expect(url).toBe('https://vault.example.org' + openPath);
    expect(init).toMatchObject({ method: 'POST', credentials: 'omit', cache: 'no-store', redirect: 'error',
      referrerPolicy: 'no-referrer' });
    expect(JSON.parse(init.body as string)).toEqual({ id: 'AQI=', access: 'Aw==' });
  });

  it.each([
    [403, 'denied'],
    [404, 'gone'],
    [429, 'limited'],
    [500, 'server'],
  ])('maps status %i to %s', async (status, failure) => {
    await expect(openRequest(respond(status, '{}'), '', id, access)).rejects.toMatchObject({ failure });
  });

  it.each([
    ['not JSON', 'nope'],
    ['not an object', '1'],
    ['null', 'null'],
    ['terms missing', JSON.stringify({ blob: 'AA==' })],
    ['blob not base64', JSON.stringify({ terms: 'AA==', blob: '!!' })],
  ])('rejects a malformed answer: %s', async (_, body) => {
    await expect(openRequest(respond(200, body), '', id, access)).rejects.toMatchObject({ failure: 'server' });
  });

  it('reports network failures', async () => {
    const fetchFn: Fetch = () => Promise.reject(new TypeError('offline'));
    await expect(openRequest(fetchFn, '', id, access)).rejects.toThrow(FetchError);
  });
});

describe('submitRequest', () => {
  it('posts id, access, enc and ct', async () => {
    const fetchFn = respond(200, '{}');
    await submitRequest(fetchFn, 'https://vault.example.org', id, access, new Uint8Array([4]), new Uint8Array([5]));
    const [url, init] = vi.mocked(fetchFn).mock.calls[0]!;
    expect(url).toBe('https://vault.example.org' + submitPath);
    expect(JSON.parse(init.body as string)).toEqual({ id: 'AQI=', access: 'Aw==', enc: 'BA==', ct: 'BQ==' });
  });

  it('maps a used-up request to gone', async () => {
    await expect(submitRequest(respond(404, '{}'), '', id, access, id, id)).rejects.toMatchObject({ failure: 'gone' });
  });
});
