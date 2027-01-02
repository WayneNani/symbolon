import { describe, expect, it, vi } from 'vitest';
import { decodeBase64 } from '../components/SiteIcon';
import { fc, scaled, bytes, text } from '../test/property';
import { errorCode } from './types';
import { de } from '../i18n/de';
import { codeOf, DESKTOP_METHODS, LOCK_EVENT, connect, type Bound } from './wails';

/** Whatever the runtime delivers, also objects that only look like an error. */
const anything = fc.oneof(fc.anything(), text(20), text(20).map((s) => new Error(s)), fc.constantFrom('toString', '__proto__', 'Locked', 'locked ', ''));

describe('the bridge to the Go side (properties)', () => {
  it('passes on known codes only, never the text of another failure', async () => {
    const known = fc.constantFrom('locked', 'not-found', 'integrity', 'pin-invalid', 'storage-full');
    // One mock for all runs: vitest keeps every mock until the end of the test, and a mock per method and run fills the
    // worker's heap in the nightly run with its many runs.
    const failing = vi.fn();
    await fc.assert(
      fc.asyncProperty(fc.oneof(anything, known, known.map((c) => new Error(c))), async (error) => {
        const code = codeOf(error);
        const said = error instanceof Error ? error.message : error;
        expect(code === said || code === 'unknown').toBe(true);
        // The same through a call: the rejection carries the code and nothing of the original text.
        failing.mockReset().mockRejectedValue(error);
        const bound: Bound = Object.fromEntries(DESKTOP_METHODS.map((name) => [name, failing]));
        const backend = connect(bound, () => () => undefined);
        const caught: unknown = await backend.getOverview().catch((e: unknown) => e);
        expect(errorCode(caught)).toBe(code);
        expect((caught as Error).message).toBe(code);
      }),
      scaled(3),
    );
    fc.assert(fc.property(known, (c) => {
      expect([codeOf(c), codeOf(new Error(c))]).toEqual([c, c]);
    }));
  });

  it('knows every code that has a text, and the events of desktop/runtime.go', () => {
    const codes = Object.keys(de).filter((k) => k.startsWith('error.') && k !== 'error.title' && k !== 'error.retry').map((k) => k.slice('error.'.length));
    expect(codes.length).toBeGreaterThan(25);
    expect(codes.map((c) => codeOf(new Error(c)))).toEqual(codes);
    const names: string[] = [];
    const backend = connect(Object.fromEntries(DESKTOP_METHODS.map((name) => [name, vi.fn()])), (name) => {
      names.push(name);
      return () => undefined;
    });
    backend.onLockChange(() => undefined);
    backend.ssh.onRequest(() => undefined);
    backend.browser.onPairing(() => undefined);
    backend.browser.onPasskey(() => undefined);
    backend.securityKey.onTouch(() => undefined);
    expect(names).toEqual(['symbolon:lock', 'symbolon:ssh', 'symbolon:browser', 'symbolon:passkey', 'symbolon:touch']);
  });

  it('reports exactly the two lock states', () => {
    fc.assert(
      fc.property(fc.array(fc.oneof(anything, fc.constantFrom('locked', 'unlocked'))), (events) => {
        const bound: Bound = Object.fromEntries(DESKTOP_METHODS.map((name) => [name, () => Promise.resolve()]));
        let emit: (...data: unknown[]) => void = () => undefined;
        const backend = connect(bound, (name, callback) => {
          if (name === LOCK_EVENT) {
            emit = callback;
          }
          return () => undefined;
        });
        const seen: unknown[] = [];
        backend.onLockChange((s) => seen.push(s));
        for (const e of events) {
          emit(e);
        }
        expect(seen).toEqual(events.filter((e) => e === 'locked' || e === 'unlocked'));
      }),
    );
  });

  it('decodes icons to their bytes and anything else to null, never an exception', () => {
    fc.assert(fc.property(bytes(0, 200), (b) => {
      expect(decodeBase64(btoa(String.fromCharCode(...b)))).toEqual(b);
    }));
    fc.assert(fc.property(fc.oneof(text(30), fc.base64String()), (s) => {
      const b = decodeBase64(s);
      if (b !== null) {
        expect(btoa(String.fromCharCode(...b)).replace(/=+$/, '')).toHaveLength(s.replace(/[\t\n\f\r ]/g, '').replace(/=+$/, '').length);
      }
    }));
  });
});
