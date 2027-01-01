import { describe, expect, it } from 'vitest';
import { FakeLinks } from './fake-links';
import { BackendError, errorCode } from './types';

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (error) {
    expect(error).toBeInstanceOf(BackendError);
    return errorCode(error);
  }
  return 'ok';
}

describe('FakeLinks', () => {
  it('refuses calls while locked and on injected failures', async () => {
    let locked = true;
    const links = new FakeLinks(() => locked);
    expect(await code(links.listShareLinks())).toBe('locked');
    locked = false;
    links.failNext('listShareLinks', 'unavailable');
    expect(await code(links.listShareLinks())).toBe('unavailable');
    expect(await code(links.listShareLinks())).toBe('ok');
  });

  it('checks ids, drafts and damaged submissions', async () => {
    const links = new FakeLinks(() => false);
    expect(await code(links.revokeRequestLink('nope'))).toBe('not-found');
    expect(await code(links.discardSubmission('r1', 99))).toBe('not-found');
    expect(await code(links.revealSubmissionValue('r1', 3, 0))).toBe('integrity');
    expect(await code(links.revealSubmissionValue('r1', 1, 7))).toBe('not-found');
    expect(await links.revealSubmissionValue('r1', 1, 0)).toBe('admin\\u202e');
    expect(await code(links.acceptSubmission('r1', 3, null))).toBe('integrity');
    expect(await code(links.revokeShareLink('nope'))).toBe('not-found');
    await links.revokeShareLink('s1');
    expect((await links.listShareLinks())[0]?.state).toBe('revoked');
    const draft = { purpose: ' ', fields: [], vaultId: 'v', expiresHours: 1, maxSubmissions: 1, password: null, email: null };
    expect(await code(links.createRequestLink(draft))).toBe('invalid');
    const created = await links.createRequestLink({ ...draft, purpose: 'x' });
    expect((await links.listRequestLinks())[0]).toMatchObject({ id: created.id, vaultName: 'Persönlich' });
    const share = { fieldIds: [], urls: false, notes: false, title: null, expiresHours: 1, maxViews: 1, password: null, email: null, allowPrivateKey: false };
    expect(await code(links.createShareLink('i', share))).toBe('invalid');
    expect(await code(links.createShareLink('i', { ...share, notes: true }))).toBe('ok');
    links.clear();
    expect(await links.getRequestInbox()).toEqual([]);
  });
});
