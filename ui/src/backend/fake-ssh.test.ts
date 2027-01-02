import { describe, expect, it } from 'vitest';
import { FakeBackend } from './fake';
import { FAKE_SOCKET, fakeFingerprint, type FakeSsh } from './fake-ssh';
import { errorCode } from './types';

const KEY = 'deploy-key';

function fake(): { backend: FakeBackend; ssh: FakeSsh } {
  const backend = new FakeBackend({ locked: false, now: () => Date.parse('2026-11-23T10:00:00Z') });
  return { backend, ssh: backend.ssh as FakeSsh };
}

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (error) {
    return errorCode(error);
  }
  return 'ok';
}

describe('FakeSsh', () => {
  it('is absent when the options leave it out', () => {
    expect(new FakeBackend({ ssh: false }).ssh).toBeUndefined();
  });

  it('reports the agent and loads keys always or once', async () => {
    const { backend, ssh } = fake();
    expect(await ssh.getAgent()).toEqual({
      available: true,
      enabled: true,
      running: false,
      socket: FAKE_SOCKET,
      problem: null,
      loadedKeys: 0,
    });
    const info = await ssh.getKey(KEY);
    expect(info).toMatchObject({ keyType: 'ssh-ed25519', comment: 'deploy@web-01', load: 'off', loaded: false, confirm: true });
    expect(info.fingerprint).toBe(fakeFingerprint(info.publicKey));
    expect(info.fingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
    await ssh.setKey(KEY, { load: 'always', lifetimeMinutes: 60, onDemand: true });
    expect(await ssh.getKey(KEY)).toMatchObject({ load: 'always', lifetimeMinutes: 60, onDemand: true, loaded: true });
    expect(await ssh.getAgent()).toMatchObject({ running: true, loadedKeys: 1 });
    await ssh.setKey(KEY, { load: 'once', lifetimeMinutes: 0, onDemand: false });
    expect(await ssh.getKey(KEY)).toMatchObject({ load: 'once', lifetimeMinutes: 0, onDemand: false });
    // Switched off: settings stay, nothing is loaded.
    await ssh.setAgentEnabled(false);
    expect(await ssh.getAgent()).toMatchObject({ enabled: false, running: false });
    expect(await ssh.getKey(KEY)).toMatchObject({ load: 'once', loaded: false });
    await ssh.setAgentEnabled(true);
    // A lock ends "once"; the setting of a trashed item no longer counts.
    await backend.lock();
    expect(await code(ssh.getAgent())).toBe('locked');
    await backend.unlock();
    expect(await ssh.getKey(KEY)).toMatchObject({ load: 'off' });
    await ssh.setKey(KEY, { load: 'always', lifetimeMinutes: 0, onDemand: false });
    await backend.trashItems([KEY]);
    expect(await ssh.getAgent()).toMatchObject({ loadedKeys: 0 });
    expect(await code(ssh.getKey(KEY))).toBe('not-found');
  });

  it('refuses other items, bad lifetimes and injected failures', async () => {
    const { backend, ssh } = fake();
    expect(await code(ssh.getKey('mail'))).toBe('invalid');
    const bare = await backend.createItem('private', {
      type: 'ssh-key',
      title: 'no public key',
      urls: [],
      fields: [{ id: null, kind: 'ssh-private-key', label: null, value: 'x' }],
      notes: '',
      tags: [],
      signIn: [],
      totpSecret: undefined,
    });
    expect(await code(ssh.getKey(bare))).toBe('invalid');
    expect(await code(ssh.getKey('nope'))).toBe('not-found');
    expect(await code(ssh.setKey(KEY, { load: 'always', lifetimeMinutes: -1, onDemand: false }))).toBe('invalid');
    expect(await code(ssh.setKey(KEY, { load: 'always', lifetimeMinutes: 10081, onDemand: false }))).toBe('invalid');
    ssh.setFailure('getLog', 'integrity');
    expect(await code(ssh.getLog())).toBe('integrity');
    ssh.setFailure('getLog', null);
    expect(await ssh.getLog()).toEqual([]);
    ssh.available = false;
    ssh.problem = 'busy';
    ssh.keyProblems.set(KEY, 'invalid');
    expect(await ssh.getAgent()).toMatchObject({ available: false, socket: null, problem: 'busy' });
    expect(await ssh.getKey(KEY)).toMatchObject({ available: false, problem: 'invalid', keyType: '', fingerprint: '' });
    ssh.keyProblems.set(KEY, 'key-changed');
    expect((await ssh.getKey(KEY)).fingerprint).not.toBe('');
  });

  it('copies the public key', async () => {
    const { ssh } = fake();
    expect(await ssh.copyPublicKey(KEY)).toEqual({ clearsAfterSeconds: 30 });
    expect(ssh.copied).toEqual(['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyKey deploy@web-01']);
  });

  it('runs one dialog, logs the answer and denies on expiry and lock', async () => {
    const { backend, ssh } = fake();
    let calls = 0;
    const off = ssh.onRequest(() => {
      calls += 1;
    });
    expect(await ssh.getConfirmation()).toBeNull();
    const once = ssh.request({ title: '' });
    const open = await ssh.getConfirmation();
    expect(open).toMatchObject({ id: '1', kind: 'login', user: 'git', expiresAt: '2026-11-23T10:00:30.000Z' });
    expect(await code(ssh.answerConfirmation('9', 'once'))).toBe('not-found');
    await ssh.answerConfirmation('1', 'once');
    expect(await once).toBe('once');
    const expired = ssh.request({ kind: 'signature', namespace: 'git' });
    ssh.expire();
    expect(await expired).toBe('deny');
    const locked = ssh.request();
    await backend.lock();
    expect(await locked).toBe('deny');
    await backend.unlock();
    ssh.expire(); // nothing open
    off();
    const log = await ssh.getLog();
    expect(log.map((e) => [e.allowed, e.reason, e.title])).toEqual([
      [false, 'not confirmed', 'SSH deploy-key'],
      [false, 'not confirmed', 'SSH deploy-key'],
      [true, '', null],
    ]);
    expect(calls).toBe(6);
  });
});
