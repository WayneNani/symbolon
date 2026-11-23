import { describe, expect, it, vi } from 'vitest';
import methods from './desktop-methods.json';
import { BackendError, errorCode, type VaultBackend } from './types';
import { codeOf, DESKTOP_METHODS, LOCK_EVENT, wailsBackend, WailsBackend, type Bound, type EventsOn } from './wails';

/** A fake of the Wails globals: every bound method records its call and resolves with its name. */
function fakeBound(): { bound: Bound; calls: [string, unknown[]][] } {
  const calls: [string, unknown[]][] = [];
  const bound: Bound = {};
  for (const name of methods) {
    bound[name] = (...args: unknown[]) => {
      calls.push([name, args]);
      return Promise.resolve(name);
    };
  }
  return { bound, calls };
}

const noEvents: EventsOn = () => () => undefined;

/** The VaultBackend methods and the arguments each one passes through. */
const cases: [keyof VaultBackend, string, unknown[]][] = [
  ['getAppInfo', 'GetAppInfo', []],
  ['getSetup', 'GetSetup', []],
  ['startPairing', 'StartPairing', [{ server: 'https://s', handle: 'h', deviceName: 'd' }]],
  ['awaitPairing', 'AwaitPairing', []],
  ['cancelPairing', 'CancelPairing', []],
  ['getSyncStatus', 'GetSyncStatus', []],
  ['syncNow', 'SyncNow', []],
  ['getLockState', 'GetLockState', []],
  ['unlock', 'Unlock', []],
  ['lock', 'Lock', []],
  ['getOverview', 'GetOverview', []],
  ['listItems', 'ListItems', [{ scope: { kind: 'all' }, text: '', filter: 'all' }]],
  ['getItem', 'GetItem', ['i']],
  ['revealField', 'RevealField', ['i', 'f']],
  ['copyField', 'CopyField', ['i', 'f']],
  ['getTotpCode', 'GetTotpCode', ['i']],
  ['copyTotpCode', 'CopyTotpCode', ['i']],
  ['openUrl', 'OpenUrl', ['i', 2]],
  ['setFavorite', 'SetFavorite', ['i', true]],
  ['generatePassword', 'GeneratePassword', []],
  ['createItem', 'CreateItem', ['v', { type: 'note' }]],
  ['updateItem', 'UpdateItem', ['i', { type: 'note' }]],
  ['addAttachment', 'AddAttachment', ['i']],
  ['saveAttachment', 'SaveAttachment', ['i', 'a']],
  ['removeAttachment', 'RemoveAttachment', ['i', 'a']],
  ['listTrash', 'ListTrash', []],
  ['moveToTrash', 'MoveToTrash', ['i']],
  ['restoreItem', 'RestoreItem', ['i']],
  ['purgeItem', 'PurgeItem', ['i']],
  ['getHistory', 'GetHistory', ['i']],
  ['getDiff', 'GetDiff', ['i', 0, 1]],
  ['revealDiffValue', 'RevealDiffValue', ['i', 0, 1, 'e']],
  ['getSecurityReport', 'GetSecurityReport', []],
  ['resolveAlert', 'ResolveAlert', ['a', 'confirm']],
];

describe('WailsBackend', () => {
  it('covers exactly the Go binding surface', () => {
    expect([...cases.map((c) => c[1])].sort()).toEqual([...DESKTOP_METHODS].sort());
  });

  it.each(cases)('%s calls %s with its arguments', async (method, goName, args) => {
    const { bound, calls } = fakeBound();
    const backend = new WailsBackend(bound, noEvents) as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(backend[method]?.(...args)).resolves.toBe(goName);
    expect(calls).toEqual([[goName, args]]);
  });

  it('maps Go error codes and nothing else', async () => {
    const { bound } = fakeBound();
    bound['GetItem'] = () => Promise.reject(new Error('not-found'));
    bound['Unlock'] = () => Promise.reject(new Error('Call to Unlock timed out'));
    const backend = new WailsBackend(bound, noEvents);
    const fail = async (p: Promise<unknown>) => {
      try {
        await p;
      } catch (error) {
        expect(error).toBeInstanceOf(BackendError);
        return errorCode(error);
      }
      return null;
    };
    expect(await fail(backend.getItem('x'))).toBe('not-found');
    expect(await fail(backend.unlock())).toBe('unknown');
    expect(codeOf('locked')).toBe('locked');
    expect(codeOf({})).toBe('unknown');
  });

  it('follows lock events and ignores other payloads', () => {
    const { bound } = fakeBound();
    let handler: (...data: unknown[]) => void = () => undefined;
    const off = vi.fn();
    const events: EventsOn = (name, cb) => {
      expect(name).toBe(LOCK_EVENT);
      handler = cb;
      return off;
    };
    const listener = vi.fn();
    const unsubscribe = new WailsBackend(bound, events).onLockChange(listener);
    handler('locked');
    handler('unlocked');
    handler('weird');
    handler();
    expect(listener.mock.calls).toEqual([['locked'], ['unlocked']]);
    unsubscribe();
    expect(off).toHaveBeenCalled();
  });

  it('refuses incomplete bindings and missing globals', () => {
    const { bound } = fakeBound();
    delete bound['GetItem'];
    expect(() => new WailsBackend(bound, noEvents)).toThrow('desktop bindings missing: GetItem');
    expect(() => wailsBackend({})).toThrow('not running in the Symbolon desktop app');
    expect(() => wailsBackend({ go: { vaultapp: { Bindings: fakeBound().bound } } })).toThrow();
    expect(wailsBackend({ go: { vaultapp: { Bindings: fakeBound().bound } }, runtime: { EventsOn: noEvents } })).toBeInstanceOf(
      WailsBackend,
    );
  });
});
