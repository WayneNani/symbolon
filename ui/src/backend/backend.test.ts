import { describe, expect, it } from 'vitest';
import { FakeBackend } from './fake';
import { fakeItem, sampleData } from './sample';
import { ITEM_SCHEMAS, isConcealedKind, isMultilineKind } from './schema';
import { BackendError, FIELD_KINDS, ITEM_TYPES, errorCode, type ItemDraft, type ListQuery } from './types';

const NOW = Date.parse('2026-11-20T12:00:00Z');

function backend(locked = false) {
  return new FakeBackend({ locked, now: () => NOW });
}

const query = (partial: Partial<ListQuery> = {}): ListQuery => ({ scope: { kind: 'all' }, text: '', filter: 'all', ...partial });

const draft = (partial: Partial<ItemDraft> = {}): ItemDraft => ({
  type: 'login',
  title: 'Neu',
  urls: [],
  fields: [],
  notes: '',
  tags: [],
  totpSecret: undefined,
  ...partial,
});

describe('BackendError and errorCode', () => {
  it('keeps the code and uses it as default message', () => {
    const error = new BackendError('integrity');
    expect(error.code).toBe('integrity');
    expect(error.message).toBe('integrity');
    expect(error.name).toBe('BackendError');
    expect(new BackendError('invalid', 'details').message).toBe('details');
  });

  it('maps foreign errors to unknown', () => {
    expect(errorCode(new BackendError('locked'))).toBe('locked');
    expect(errorCode(new Error('secret text'))).toBe('unknown');
    expect(errorCode('string')).toBe('unknown');
  });
});

describe('schema', () => {
  it('conceals secret kinds only', () => {
    const concealed = FIELD_KINDS.filter(isConcealedKind);
    expect(concealed).toEqual([
      'hidden',
      'password',
      'pin',
      'card-number',
      'card-cvv',
      'ssh-private-key',
      'passphrase',
      'api-key',
      'api-secret',
    ]);
  });

  it('marks multi-line kinds', () => {
    expect(FIELD_KINDS.filter(isMultilineKind)).toEqual(['address', 'ssh-private-key', 'ssh-public-key']);
  });

  it('has a schema per item type whose defaults are allowed kinds', () => {
    for (const type of ITEM_TYPES) {
      const schema = ITEM_SCHEMAS[type];
      for (const kind of schema.defaults) {
        expect(schema.kinds).toContain(kind);
      }
    }
    expect(ITEM_SCHEMAS.file.creatable).toBe(false);
  });
});

describe('sample data', () => {
  it('never puts concealed values into the item detail', () => {
    for (const item of sampleData(NOW).items) {
      for (const field of item.detail.fields) {
        expect(field.value === null).toBe(field.concealed);
      }
    }
  });

  it('builds minimal items with defaults', () => {
    const item = fakeItem({ id: 'x', vaultId: 'v', type: 'note', title: 'X', subtitle: '' }, NOW);
    expect(item.detail).toMatchObject({ fields: [], urls: [], notes: null, totp: null, passkey: null, versions: 1 });
    expect(item.lastUsed).toBe(0);
  });
});

describe('FakeBackend', () => {
  it('starts locked by default and reports app info', async () => {
    const fake = new FakeBackend();
    expect(await fake.getLockState()).toBe('locked');
    expect(await fake.getAppInfo()).toEqual({ platform: 'linux', unlockMethod: 'polkit', preview: true });
    await expect(fake.getOverview()).rejects.toMatchObject({ code: 'locked' });
  });

  it('notifies lock listeners until unsubscribed', async () => {
    const fake = backend(true);
    const states: string[] = [];
    const unsubscribe = fake.onLockChange((state) => states.push(state));
    await fake.unlock();
    await fake.lock();
    unsubscribe();
    await fake.unlock();
    expect(states).toEqual(['unlocked', 'locked']);
  });

  it('injects and clears failures', async () => {
    const fake = backend();
    fake.setFailure('getOverview', 'unavailable');
    await expect(fake.getOverview()).rejects.toMatchObject({ code: 'unavailable' });
    fake.setFailure('getOverview', null);
    await expect(fake.getOverview()).resolves.toMatchObject({ allCount: 14 });
  });

  it('counts vaults, favourites and alerts in the overview', async () => {
    const overview = await backend().getOverview();
    expect(overview.vaults.find((v) => v.id === 'private')?.itemCount).toBe(5);
    expect(overview.favoriteCount).toBe(2);
    expect(overview.securityAttention).toBe(1);
  });

  it('lists by scope, filter and text, never with concealed values', async () => {
    const fake = backend();
    const titles = async (q: ListQuery) => (await fake.listItems(q)).map((item) => item.title);
    expect(await titles(query({ scope: { kind: 'favorites' } }))).toEqual(['Bank', 'Forgejo']);
    expect(await titles(query({ scope: { kind: 'recent' } }))).toEqual(['Forgejo', 'Hypervisor', 'Bank']);
    expect(await titles(query({ scope: { kind: 'vault', vaultId: 'homelab' } }))).toEqual([
      'Backup-Schlüssel',
      'Forgejo Runner Token',
    ]);
    expect(await titles(query({ filter: 'passkey' }))).toEqual(['Bank', 'Forgejo']);
    expect(await titles(query({ filter: 'card' }))).toEqual(['Kreditkarte']);
    expect(await titles(query({ text: '  GIT.example ' }))).toEqual(['Forgejo', 'Forgejo Runner Token']);
    expect(await titles(query({ text: 'verträge' }))).toEqual(['Versicherung']);
    const list = await fake.listItems(query());
    expect(JSON.stringify(list)).not.toContain('Tanne-Fluss-Kompass-81');
    expect(list.find((item) => item.id === 'forgejo')?.copyFieldId).toBe('forgejo-f1');
    expect(list.find((item) => item.id === 'wifi')?.copyFieldId).toBe('wifi-f1');
    expect(list.find((item) => item.id === 'insurance')?.copyFieldId).toBeNull();
  });

  it('returns details without secrets and reveals on request', async () => {
    const fake = backend();
    const item = await fake.getItem('forgejo');
    expect(JSON.stringify(item)).not.toContain('Tanne-Fluss-Kompass-81');
    expect(await fake.revealField('forgejo', 'forgejo-f1')).toBe('Tanne-Fluss-Kompass-81');
    await expect(fake.revealField('forgejo', 'forgejo-f0')).rejects.toMatchObject({ code: 'not-found' });
    await expect(fake.getItem('missing')).rejects.toMatchObject({ code: 'not-found' });
  });

  it('copies fields and TOTP codes through the backend', async () => {
    const fake = new FakeBackend({ locked: false, now: () => NOW, clipboardSeconds: 45 });
    expect(await fake.copyField('forgejo', 'forgejo-f0')).toEqual({ clearsAfterSeconds: 45 });
    expect(await fake.copyTotpCode('forgejo')).toEqual({ clearsAfterSeconds: 45 });
    expect(fake.copied).toEqual([
      { itemId: 'forgejo', fieldId: 'forgejo-f0' },
      { itemId: 'forgejo', fieldId: 'totp' },
    ]);
    await expect(fake.copyField('forgejo', 'nope')).rejects.toMatchObject({ code: 'not-found' });
    await expect(fake.copyTotpCode('netflix')).rejects.toMatchObject({ code: 'not-found' });
    const recent = await fake.listItems(query({ scope: { kind: 'recent' } }));
    expect(recent.map((item) => item.id)).toContain('forgejo');
  });

  it('derives TOTP codes from the time window', async () => {
    const fake = backend();
    const code = await fake.getTotpCode('forgejo');
    expect(code.code).toMatch(/^\d{6}$/);
    expect(code.period).toBe(30);
    expect(code.validUntil).toBe(Date.parse('2026-11-20T12:00:30Z'));
  });

  it('opens only existing URLs and sets favourites', async () => {
    const fake = backend();
    await fake.openUrl('forgejo', 0);
    expect(fake.opened).toEqual([{ itemId: 'forgejo', urlIndex: 0 }]);
    await expect(fake.openUrl('forgejo', 1)).rejects.toMatchObject({ code: 'not-found' });
    await fake.setFavorite('netflix', true);
    expect((await fake.getItem('netflix')).favorite).toBe(true);
  });

  it('generates distinct passwords', async () => {
    const fake = backend();
    const first = await fake.generatePassword();
    expect(first).toMatch(/^\w+-\w+-\w+-\d+$/);
    expect(await fake.generatePassword()).not.toBe(first);
  });

  it('creates items in writable vaults and validates drafts', async () => {
    const fake = backend();
    await expect(fake.createItem('streaming', draft())).rejects.toMatchObject({ code: 'invalid' });
    await expect(fake.createItem('missing', draft())).rejects.toMatchObject({ code: 'invalid' });
    await expect(fake.createItem('private', draft({ title: ' ' }))).rejects.toMatchObject({ code: 'invalid' });
    await expect(fake.createItem('private', draft({ type: 'totp' }))).rejects.toMatchObject({ code: 'invalid' });
    const id = await fake.createItem(
      'private',
      draft({
        title: ' Router ',
        urls: ['https://router.example'],
        notes: 'Keller',
        fields: [
          { id: null, kind: 'username', label: null, value: 'admin' },
          { id: null, kind: 'password', label: null, value: 'geheim-1' },
          { id: null, kind: 'pin', label: 'PIN', value: undefined },
        ],
        totpSecret: 'ABC',
      }),
    );
    const item = await fake.getItem(id);
    expect(item).toMatchObject({ title: 'Router', notes: 'Keller', versions: 1, totp: { issuer: 'Router' } });
    expect(item.fields.map((f) => f.value)).toEqual(['admin', null, null]);
    const [, password, pin] = item.fields;
    expect(await fake.revealField(id, password?.id ?? '')).toBe('geheim-1');
    expect(await fake.revealField(id, pin?.id ?? '')).toBe('');
    const summaries = await fake.listItems(query({ text: 'router' }));
    expect(summaries[0]?.subtitle).toBe('https://router.example');
  });

  it('updates items and keeps concealed values that are not replaced', async () => {
    const fake = backend();
    const before = await fake.getItem('forgejo');
    await fake.updateItem('forgejo', {
      type: 'login',
      title: 'Forgejo neu',
      urls: [],
      notes: '',
      tags: ['git'],
      totpSecret: undefined,
      fields: before.fields.map((field) => ({ id: field.id, kind: field.kind, label: field.label, value: field.value ?? undefined })),
    });
    const after = await fake.getItem('forgejo');
    expect(after).toMatchObject({ title: 'Forgejo neu', notes: null, tags: ['git'], versions: 5 });
    expect(after.totp).not.toBeNull();
    expect(await fake.revealField('forgejo', 'forgejo-f1')).toBe('Tanne-Fluss-Kompass-81');
    await expect(fake.updateItem('forgejo', draft({ title: '' }))).rejects.toMatchObject({ code: 'invalid' });
  });

  it('accepts a TOTP item without a new secret when one is stored', async () => {
    const fake = backend();
    const id = await fake.createItem('private', draft({ type: 'totp', totpSecret: 'ABC' }));
    await expect(fake.updateItem(id, draft({ type: 'totp' }))).resolves.toBeUndefined();
  });

  it('computes the security report from item badges', async () => {
    const report = await backend().getSecurityReport();
    expect(report).toMatchObject({ exposed: 1, reused: 1, weak: 2, passkeyCapable: 27 });
    expect(report.findings.map((f) => `${f.itemId}:${f.problem}`)).toEqual([
      'shop:exposed',
      'shop:weak',
      'mail:reused',
      'mail:weak',
    ]);
  });

  it('resolves alerts by confirming or rejecting', async () => {
    const confirmed = backend();
    await confirmed.resolveAlert('alert-1', 'confirm');
    const afterConfirm = await confirmed.getSecurityReport();
    expect(afterConfirm.alerts).toEqual([]);
    expect(afterConfirm.devices.find((d) => d.id === 'icloud')?.status).toBe('active');

    const rejected = backend();
    await rejected.resolveAlert('alert-1', 'reject');
    const afterReject = await rejected.getSecurityReport();
    expect(afterReject.devices.map((d) => d.id)).not.toContain('icloud');
    expect(afterReject.events[0]).toMatchObject({ kind: 'device-removed', subject: 'iCloud-Schlüsselbund', isNew: true });
    await expect(rejected.resolveAlert('alert-1', 'confirm')).rejects.toMatchObject({ code: 'not-found' });
  });
});
