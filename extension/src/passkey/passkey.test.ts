/** Page script, relay, background and a fake app together (spec/14 BX-43 to BX-48): what the page gets, and when the browser goes on. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fakeTime, HOST, open, sender, settle, until, type Page } from '../test/passkey';
import { ORIGIN, World } from '../test/world';
import { ANSWER, ASK } from './messages';
import { FOCUS_MS, install } from './page';
import { Passkeys, passkeySite } from './service';
import { siteOf } from '../lib/origin';

const challenge = new Uint8Array([1, 2, 3]);
const creation = { rp: { id: HOST, name: 'Example' }, user: { id: new Uint8Array([9]), name: 'alice', displayName: 'Alice' }, challenge, pubKeyCredParams: [{ type: 'public-key' as const, alg: -7 }] };
const assertion = { rpId: HOST, challenge };
const signedIn = {
  id: 'AQI', rawId: 'AQI', type: 'public-key', authenticatorAttachment: 'platform', clientExtensionResults: {},
  response: { clientDataJSON: 'e30', authenticatorData: 'AAE', signature: 'AgM', userHandle: 'CQ' },
};
const created = {
  ...signedIn, clientExtensionResults: { credProps: { rk: true } },
  response: { clientDataJSON: 'e30', authenticatorData: 'AAE', attestationObject: 'oA', publicKey: 'BAU', publicKeyAlgorithm: -7, transports: ['internal'] },
};

let w: World;
let page: ReturnType<typeof open>;
beforeEach(async () => {
  w = new World();
  await w.pair();
  w.granted.add(HOST);
  w.verifies = true;
  w.app.answers.set('passkey-begin', { accepted: true, verifies: true });
  finish('done', signedIn);
  page = open(w);
});
afterEach(() => {
  vi.useRealTimers();
});

function finish(result: string, response?: unknown): void {
  w.app.answers.set('passkey-finish', { result, response: response === undefined ? '' : JSON.stringify(response) });
}
const ops = () => w.app.requests.map((r) => r['op']);
/** The app has the request and waits for the user. */
const asking = (times = 1) => until(() => ops().filter((o) => o === 'passkey-finish').length === times);
const closed = () => until(() => w.pipes.at(-1)?.closed === true);
const name = (p: Promise<unknown>) => p.then(() => 'ok', (e: unknown) => (e as Error).name);
const get = (o: Partial<CredentialRequestOptions> = {}, p: Page = page) => p.credentials.get({ publicKey: assertion, ...o });
const create = (o: Partial<CredentialCreationOptions> = {}, p: Page = page) => p.credentials.create({ publicKey: creation, ...o });
/** The request went to the browser's own function, with the very options of the page. */
async function byBrowser(p: Promise<unknown>, on: Page = page): Promise<void> {
  await expect(p).resolves.toBe(on.browser.answer);
  expect(on.browser.calls.length).toBe(++on.browser.seen);
}

describe('a passkey request', () => {
  it('signs in with the answer of the app', async () => {
    const c = (await get()) as PublicKeyCredential;
    const r = c.response as AuthenticatorAssertionResponse;
    expect(c).toBeInstanceOf(page.PublicKeyCredential);
    expect(r instanceof page.AuthenticatorAssertionResponse).toBe(true);
    expect([c.id, c.type, c.authenticatorAttachment, c.getClientExtensionResults(), c.toJSON()]).toEqual(['AQI', 'public-key', 'platform', {}, signedIn]);
    expect([c.rawId, r.clientDataJSON, r.authenticatorData, r.signature, r.userHandle].map((b) => Array.from(new Uint8Array(b!)))).toEqual([[1, 2], [123, 125], [0, 1], [2, 3], [9]]);
    expect(page.browser.calls).toEqual([]);
    expect(w.app.requests).toEqual([
      { op: 'passkey-begin', origin: ORIGIN, kind: 'get', request: JSON.stringify({ rpId: HOST, challenge: 'AQID' }) },
      { op: 'passkey-finish' },
    ]);
    expect(w.pipes.at(-1)?.closed).toBe(true);
    expect(page.wires.every((x) => x.closed)).toBe(true);
  });

  it('creates a passkey', async () => {
    finish('done', created);
    const c = (await create()) as PublicKeyCredential;
    const r = c.response as AuthenticatorAttestationResponse;
    expect(r instanceof page.AuthenticatorAttestationResponse).toBe(true);
    expect(c.getClientExtensionResults()).toEqual({ credProps: { rk: true } });
    expect([r.attestationObject, r.getAuthenticatorData(), r.getPublicKey()!].map((b) => Array.from(new Uint8Array(b)))).toEqual([[160], [0, 1], [4, 5]]);
    expect([r.getPublicKeyAlgorithm(), r.getTransports()]).toEqual([-7, ['internal']]);
    expect(w.app.requests[0]).toMatchObject({ kind: 'create', origin: ORIGIN });
  });

  it('BX-44: gives an error for every end but "elsewhere", which the browser takes', async () => {
    finish('cancelled');
    expect(await name(get())).toBe('NotAllowedError');
    expect(await name(create())).toBe('NotAllowedError');
    finish('exists');
    expect(await name(create())).toBe('InvalidStateError');
    expect(page.browser.calls).toEqual([]);
    finish('elsewhere');
    const options = { publicKey: creation };
    await byBrowser(page.credentials.create(options));
    expect(page.browser.calls[0]?.options).toBe(options);
    expect(page.browser.calls[0]?.self).toBe(page.credentials);
    // An answer that is none.
    finish('done', { ...signedIn, rawId: 7 });
    expect(await name(get())).toBe('TypeError');
  });

  it('BX-44: the browser answers what the app does not take, or what it cannot', async () => {
    w.app.answers.set('passkey-begin', { accepted: false, verifies: false });
    await byBrowser(get());
    expect(w.verifies).toBe(false);
    expect(ops()).toEqual(['passkey-begin']);
    w.app.answers.set('passkey-begin', 'invalid');
    await byBrowser(create());
    w.mode = 'no-app';
    await byBrowser(get());
    w.pairing = null;
    await byBrowser(get());
  });

  it('BX-44: the browser answers at once what is not for the app', async () => {
    const other = { password: true } as Partial<CredentialRequestOptions>;
    for (const o of [other, { publicKey: undefined }, { mediation: 'conditional' }, { mediation: 'silent' }, { signal: AbortSignal.abort() }] as Partial<CredentialRequestOptions>[]) {
      await byBrowser(get(o));
    }
    await byBrowser(page.credentials.get());
    await byBrowser(get({ publicKey: { challenge: 'text' } as unknown as PublicKeyCredentialRequestOptions }));
    page.navigator.userActivation.isActive = false;
    await byBrowser(get());
    page.navigator.userActivation.isActive = true;
    page.document.forbidden = 'publickey-credentials-get';
    await byBrowser(get());
    page.document.forbidden = 'publickey-credentials-create';
    await byBrowser(create());
    expect(page.wires).toEqual([]);
    page.document.featurePolicy = undefined;
    await byBrowser(get({ publicKey: { rpId: HOST, challenge: new Uint8Array(16_384) } }));
    expect(w.pipes.filter((p) => !p.closed)).toEqual([]);
    expect(ops()).toEqual([]);
    expect(await name(get({ mediation: 'required' }))).toBe('ok');
    expect(ops()).toEqual(['passkey-begin', 'passkey-finish']);
  });

  it('BX-44: the browser goes on where the extension is gone or has no relay', async () => {
    page.runtime.connect = () => {
      throw new Error('Extension context invalidated.');
    };
    page.runtime.capable = () => Promise.reject(new Error('gone'));
    await byBrowser(get());
    expect(await page.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()).toBe(false);
  });

  it('BX-44: the browser answers a page without the focus', async () => {
    page.document.focus = false;
    await byBrowser(get());
    expect(page.wires).toEqual([]);
  });

  it('BX-48: an open page goes on when the extension was updated', async () => {
    page.runtime.capable = () => {
      throw new Error('Extension context invalidated.');
    };
    expect(await page.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()).toBe(false);
  });

  it('BX-44: a lost connection lets a sign-in go on in the browser, but never a new passkey', async () => {
    w.app.answers.set('passkey-finish', new Promise(() => undefined));
    const lose = async (p: Promise<unknown>) => {
      await asking();
      w.app.requests.splice(0);
      w.pipes.at(-1)?.end();
      return p;
    };
    await byBrowser(lose(get()));
    expect(await name(lose(create()))).toBe('NotAllowedError');
    // The same when the background itself ends.
    const ended = async (p: Promise<unknown>) => {
      await asking();
      w.app.requests.splice(0);
      page.wires.at(-1)?.close();
      return p;
    };
    await byBrowser(ended(get()));
    expect(await name(ended(create()))).toBe('NotAllowedError');
  });

  it('BX-44: the signal of the page ends the request in the app', async () => {
    w.app.answers.set('passkey-finish', new Promise(() => undefined));
    const stop = new AbortController();
    const p = get({ signal: stop.signal });
    await asking();
    expect(w.pipes.at(-1)?.closed).toBe(false);
    stop.abort(new RangeError('reason of the page'));
    expect(await name(p)).toBe('RangeError');
    await closed();
    // The next one starts anew; a late signal of the old one does nothing.
    finish('done', signedIn);
    expect(await name(get())).toBe('ok');
    const late = new AbortController();
    expect(await name(get({ signal: late.signal }))).toBe('ok');
    w.app.answers.set('passkey-finish', new Promise(() => undefined));
    void name(get());
    await asking(4);
    late.abort();
    await settle();
    expect(w.pipes.at(-1)?.closed).toBe(false);
    expect(page.browser.calls).toEqual([]);
  });

  it('BX-44: the end of the page ends the request in the app', async () => {
    w.app.answers.set('passkey-finish', new Promise(() => undefined));
    page.dispatchEvent(new Event('pagehide')); // nothing is open
    const p = name(create());
    await asking();
    page.dispatchEvent(new Event('pagehide'));
    expect(await p).toBe('NotAllowedError');
    await closed();
    // A tab that closes before the app was asked starts nothing there.
    const count = w.pipes.length;
    let granted: (v: boolean) => void = () => undefined;
    const checked = vi.spyOn(w.api, 'granted').mockReturnValue(new Promise((r) => (granted = r)));
    void name(get());
    await until(() => checked.mock.calls.length === 1);
    page.wires.at(-1)?.close(0);
    await settle();
    granted(true);
    await settle();
    expect(w.pipes.length).toBe(count);
  });

  it('BX-15: takes one request at a time, the browser gets the second', async () => {
    let done: (v: unknown) => void = () => undefined;
    w.app.answers.set('passkey-finish', new Promise((r) => (done = r)));
    const first = get();
    await asking();
    await byBrowser(get());
    // A second page script, or a page that plays one, gets nothing either.
    const heard = page.heard(ANSWER);
    page.dispatchEvent(new CustomEvent(ASK, { detail: JSON.stringify({ id: 99, op: 'start', kind: 'get', request: '{}' }) }));
    page.dispatchEvent(new CustomEvent(ASK, { detail: JSON.stringify({ id: 99, op: 'abort' }) }));
    expect(heard).toEqual([]);
    done({ result: 'done', response: JSON.stringify(signedIn) });
    expect(((await first) as Credential).id).toBe('AQI');
    expect(ops()).toEqual(['passkey-begin', 'passkey-finish']);
  });
});

describe('time limits', () => {
  it('BX-44: the app has five seconds for each answer before its dialog', async () => {
    fakeTime();
    for (const op of ['hello', 'passkey-begin']) {
      if (op === 'hello') {
        w.mode = 'locked';
        vi.spyOn(w.app, 'serve');
        w.wake = 'awake';
        w.app.serve = () => new Promise(() => undefined); // awake, then silence
      } else {
        w = new World();
        await w.pair();
        w.granted.add(HOST);
        page = open(w);
        w.app.answers.set('passkey-begin', new Promise(() => undefined));
      }
      const p = get();
      await until(() => (op === 'hello' ? w.wakes === 1 : ops().length === 1));
      await settle();
      await vi.advanceTimersByTimeAsync(4999);
      expect(page.browser.calls).toEqual([]);
      await vi.advanceTimersByTimeAsync(1);
      await byBrowser(p);
      expect(w.pipes.at(-1)?.closed).toBe(true);
    }
  });

  it.each([[undefined, 120_000], [600_000, 120_000], [30_000, 30_000], [1, 10_000]])('BX-44: a page that waits %s ms gets its error after %s ms', async (timeout, want) => {
    fakeTime();
    w.app.answers.set('passkey-finish', new Promise(() => undefined));
    const p = name(get({ publicKey: { ...assertion, ...(timeout === undefined ? {} : { timeout }) } }));
    await asking();
    await settle();
    await vi.advanceTimersByTimeAsync(want - 1);
    expect(w.pipes.at(-1)?.closed).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(await p).toBe('NotAllowedError');
    expect(w.pipes.at(-1)?.closed).toBe(true);
    expect(page.browser.calls).toEqual([]);
  });

  it('BX-44: the browser takes over only when the page has the focus again', async () => {
    fakeTime();
    finish('elsewhere');
    const p = get();
    page.document.focus = false;
    await until(() => page.wires[0]?.closed === true);
    await settle();
    await vi.advanceTimersByTimeAsync(5000);
    expect(page.browser.calls).toEqual([]);
    page.document.focus = true;
    await vi.advanceTimersByTimeAsync(200);
    await byBrowser(p);
    page.document.focus = true;
    const never = name(get());
    page.document.focus = false;
    await until(() => page.wires[1]?.closed === true);
    await settle();
    await vi.advanceTimersByTimeAsync(FOCUS_MS);
    expect(await never).toBe('NotAllowedError');
    expect(page.browser.calls.length).toBe(1);
  });
});

describe('a locked app', () => {
  beforeEach(() => {
    w.mode = 'locked';
  });

  it('BX-47: asks for the unlock and goes on after it', async () => {
    expect(await name(get())).toBe('ok');
    expect(w.wakes).toBe(1);
    expect(ops()).toEqual(['passkey-begin', 'passkey-finish']);
    expect(w.pipes.every((p) => p === w.pipes[0] || p.closed)).toBe(true);
  });

  it('BX-47: leaves the user alone for ten minutes after "Nicht jetzt", or until the popup opens', async () => {
    w.wake = 'denied';
    await byBrowser(get());
    await byBrowser(get());
    expect(w.wakes).toBe(1);
    // Another tab of the host may ask.
    const second = open(w, { ...sender, tab: { id: 8 } });
    await byBrowser(get({}, second), second);
    expect(w.wakes).toBe(2);
    w.now += 10 * 60_000 - 1;
    await byBrowser(get());
    expect(w.wakes).toBe(2);
    w.now += 1;
    await byBrowser(get());
    expect(w.wakes).toBe(3);
    await w.state();
    await byBrowser(get());
    expect(w.wakes).toBe(4);
  });

  it.each(['busy', 'old'] as const)('BX-47: the browser goes on at once when the app is %s', async (wake) => {
    w.wake = wake;
    await byBrowser(create());
    await byBrowser(create());
    expect(w.wakes).toBe(2);
  });

  it('BX-47: the time and the signal of the page end the wait for the unlock', async () => {
    fakeTime();
    w.wake = 'never';
    const late = name(get({ publicKey: { ...assertion, timeout: 20_000 } }));
    await until(() => w.wakes === 1);
    await settle();
    await vi.advanceTimersByTimeAsync(19_999);
    expect(w.pipes.at(-1)?.closed).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(await late).toBe('NotAllowedError');
    expect(w.pipes.at(-1)?.closed).toBe(true);
    const stop = new AbortController();
    const p = name(get({ signal: stop.signal }));
    await until(() => w.wakes === 2);
    expect(w.pipes.at(-1)?.closed).toBe(false);
    stop.abort();
    expect(await p).toBe('AbortError');
    await closed();
  });

  it('BX-44: stays as it is for a request that only a security key can answer', async () => {
    const allow = (...transports: (AuthenticatorTransport[] | undefined)[]) =>
      get({ publicKey: { ...assertion, allowCredentials: transports.map((t) => ({ type: 'public-key', id: challenge, ...(t === undefined ? {} : { transports: t }) })) } });
    await byBrowser(allow(['usb', 'nfc'], ['usb']));
    expect(w.wakes).toBe(0);
    w.wake = 'busy';
    for (const t of [[['usb'], undefined], [['usb'], []], [['usb', 'internal']], [['hybrid']], []] as (AuthenticatorTransport[] | undefined)[][]) {
      const before = w.wakes;
      await byBrowser(allow(...t));
      expect(w.wakes).toBe(before + 1);
    }
  });
});

describe('who may ask', () => {
  it.each([
    ['another extension', { ...sender, id: 'other' }],
    ['a page of the extension', { id: sender.id!, frameId: 0, origin: ORIGIN }],
    ['a frame', { ...sender, frameId: 1 }],
    ['a sandboxed page', { ...sender, origin: 'null' }],
    ['an http page', { ...sender, origin: `http://${HOST}` }],
    ['a page of a host that is off', { ...sender, origin: 'https://example.org' }],
    ['nobody', { id: sender.id! }],
  ])('BX-45: %s gets the browser', async (_, from) => {
    w.granted.add('');
    const p = open(w, from);
    await byBrowser(get({}, p), p);
    expect(ops()).toEqual([]);
    expect(await p.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()).toBe(false);
  });

  it('BX-45: names the origin that the browser says, whatever the page claims', async () => {
    page.dispatchEvent(new CustomEvent(ASK, { detail: JSON.stringify({ id: 1, op: 'start', kind: 'get', request: '{}', origin: 'https://bank.example' }) }));
    await asking();
    expect(w.app.requests[0]).toEqual({ op: 'passkey-begin', origin: ORIGIN, kind: 'get', request: '{}' });
  });

  it('BX-43: a host that the user switched off goes back to the browser, also in an open page', async () => {
    w.granted.clear();
    await byBrowser(get());
    expect(ops()).toEqual([]);
  });

  it('BX-45: ignores what is no request', async () => {
    const heard = page.heard(ANSWER);
    for (const detail of ['', 'null', '{}', '{"id":"1","op":"start"}', '{"id":1,"op":"other"}', '{"id":1,"op":"start","kind":"get"}', '{"id":1,"op":"start","kind":"delete","request":"{}"}']) {
      page.dispatchEvent(new CustomEvent(ASK, { detail }));
    }
    await settle();
    expect(heard).toEqual([]);
    expect(page.wires).toEqual([]);
    // An answer nobody waits for.
    page.dispatchEvent(new CustomEvent(ANSWER, { detail: '{"id":5,"outcome":"done"}' }));
  });

  it('BX-44: an answer that crosses the signal of the page means nothing', async () => {
    const port = { message: undefined as ((m: unknown) => void) | undefined, end: (): void => undefined };
    page.runtime.connect = () => ({
      postMessage: () => undefined,
      disconnect: () => undefined,
      onMessage: { addListener: (l) => (port.message = l) },
      onDisconnect: { addListener: (l) => (port.end = l) },
    });
    const stop = new AbortController();
    const p = name(get({ signal: stop.signal }));
    stop.abort();
    const heard = page.heard(ANSWER);
    port.message?.({ outcome: 'native', response: '' });
    port.end();
    expect(heard).toEqual([]);
    expect(await p).toBe('AbortError');
    expect(page.browser.calls).toEqual([]);
  });

  it('BX-45: the background takes one valid request per port and no other port', async () => {
    const passkeys = new Passkeys(w.deps(), sender.id!);
    const port = (n: string) => {
      const listeners: { message?: (m: unknown) => void; end?: () => void } = {};
      const sent: unknown[] = [];
      const p = {
        name: n, sender, disconnect: vi.fn(), postMessage: (m: unknown) => sent.push(m),
        onMessage: { addListener: (l: (m: unknown) => void) => (listeners.message = l) },
        onDisconnect: { addListener: (l: () => void) => (listeners.end = l) },
      };
      passkeys.connect(p);
      return { p, listeners, sent };
    };
    const other = port('other');
    expect(other.p.disconnect).toHaveBeenCalled();
    expect(other.listeners).toEqual({});
    const { listeners, sent } = port('passkey');
    for (const m of [null, 'x', { kind: 'get' }]) {
      listeners.message?.(m);
    }
    listeners.end?.(); // before any request
    await settle();
    expect(ops()).toEqual([]);
    listeners.message?.({ kind: 'get', request: '{}' });
    listeners.message?.({ kind: 'get', request: '{}' });
    await vi.waitFor(() => {
      expect(sent).toEqual([{ outcome: 'done', response: JSON.stringify(signedIn) }]);
    });
    expect(ops()).toEqual(['passkey-begin', 'passkey-finish']);
  });

  it.each([['https://example.org', true], ['https://example.org:8443', true], ['http://example.org', false], ['https://localhost', false], ['https://192.0.2.1', false], ['file:///x', false]])(
    'BX-43: %s can have passkeys: %s', (url, want) => {
      expect(passkeySite(siteOf(url))).toBe(want);
    });
});

describe('what a page learns', () => {
  const capability = async (p: Page) => [
    await p.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(),
    await p.PublicKeyCredential.getClientCapabilities(),
  ];
  const yes = [true, { conditionalGet: true, userVerifyingPlatformAuthenticator: true, passkeyPlatformAuthenticator: true }];
  const no = [false, { conditionalGet: true, userVerifyingPlatformAuthenticator: false }];

  it('BX-48: a platform authenticator only if the lock can verify the user', async () => {
    expect(await capability(page)).toEqual(yes);
    w.verifies = false;
    expect(await capability(page)).toEqual(no);
    page.browser.platform = true;
    expect((await capability(page))[0]).toBe(true);
    page.browser.platform = false;
    w.verifies = true;
    w.pairing = null;
    expect(await capability(page)).toEqual(no);
  });

  it('BX-48: the same whether the app is open, locked or gone, and without asking it', async () => {
    const before = w.pipes.length;
    for (const mode of ['serve', 'locked', 'no-app'] as const) {
      w.mode = mode;
      expect(await capability(page)).toEqual(yes);
    }
    expect(w.pipes.length).toBe(before);
  });

  it('asks the page script only once, however often it is injected', async () => {
    const own = Object.getOwnPropertyDescriptors(page.CredentialsContainer.prototype);
    install(page.window);
    expect(Object.getOwnPropertyDescriptors(page.CredentialsContainer.prototype)).toEqual(own);
    expect(await name(get())).toBe('ok');
  });
});
