import { describe, expect, it, vi } from 'vitest';
import { FAKE_EXTENSION_CODE, FakeBrowser } from './fake-browser';
import { BackendError } from './types';

describe('FakeBrowser', () => {
  it('denies after three wrong codes and refuses unknown dialogs and extensions', async () => {
    const b = new FakeBrowser(() => 0);
    const listener = vi.fn();
    const off = b.onPairing(listener);
    const id = b.request();
    await expect(b.answerPairing('x', '1')).rejects.toBeInstanceOf(BackendError);
    await expect(b.denyPairing('x')).rejects.toBeInstanceOf(BackendError);
    expect((await b.answerPairing(id, '1')).triesLeft).toBe(2);
    await b.answerPairing(id, '1');
    expect(await b.answerPairing(id, '1')).toEqual({ paired: false, code: '', triesLeft: 0 });
    expect(await b.getPairing()).toBeNull();
    await expect(b.removeExtension('none')).rejects.toBeInstanceOf(BackendError);
    const id2 = b.request();
    await b.answerPairing(id2, `${FAKE_EXTENSION_CODE.slice(0, 4)} ${FAKE_EXTENSION_CODE.slice(4)}`);
    const [ext] = await b.listExtensions();
    await b.removeExtension(ext!.id);
    expect(await b.listExtensions()).toEqual([]);
    off();
    b.request();
    expect(listener).toHaveBeenCalledTimes(4);
    expect(new FakeBrowser().request()).toBe('1');
  });

  it('refuses an answer to a passkey prompt that is closed', async () => {
    await expect(new FakeBrowser().dismissPasskey('1', 'cancelled')).rejects.toEqual(new BackendError('not-found'));
  });
});
