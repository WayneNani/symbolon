import { describe, expect, it } from 'vitest';
import { FakeBackend } from './fake';
import { fakeKey } from './fake-transparency';
import { diffSnapshots, type Snapshot } from './fake-history';
import { fakeItem, sampleData } from './sample';
import { ITEM_SCHEMAS, isConcealedKind, isMultilineKind } from './schema';
import { ALERT_KINDS, BackendError, ERROR_CODES, FIELD_KINDS, ITEM_TYPES, SIGN_IN_KINDS, errorCode, type ItemDraft, type ListQuery } from './types';
import values from './values.json';

const NOW = Date.parse('2026-11-20T12:00:00Z');

/** Live sample items with an exposed, reused or weak password. */
const SECURITY_PROBLEMS = 2;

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
  signIn: [],
  totpSecret: undefined,
  ...partial,
});

it('knows exactly the values of the Go core (TestValuesFile)', () => {
  const sorted = (list: readonly string[]) => [...list].sort();
  expect({ alertKinds: sorted(ALERT_KINDS), errorCodes: sorted(ERROR_CODES), fieldKinds: sorted(FIELD_KINDS), signInKinds: sorted(SIGN_IN_KINDS) }).toEqual(values);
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

  it('keeps a version per change, the trashed ones last', () => {
    for (const item of sampleData(NOW).items) {
      expect(item.history.map((v) => v.rev)).toEqual(item.history.map((_, index) => index + 1));
      expect(item.detail.versions).toBe(item.history.length);
      expect(item.history.at(-1)?.change).toMatch(item.trashedAt === null ? /^(created|changed)$/ : /^trashed$/);
    }
  });

  it('builds minimal items with defaults', () => {
    const item = fakeItem({ id: 'x', vaultId: 'v', type: 'note', title: 'X', subtitle: '' }, NOW);
    expect(item.detail).toMatchObject({ fields: [], urls: [], notes: null, totp: null, passkey: null, versions: 1 });
    expect(item.lastUsed).toBe(0);
  });
});

describe('FakeBackend', () => {
  it('answers nothing about sharing while locked, and nothing about a vault that is not there', async () => {
    await expect(backend(true).sharing?.getAccess('household')).rejects.toMatchObject({ code: 'locked' });
    await expect(backend().sharing?.getAccess('x')).rejects.toMatchObject({ code: 'not-found' });
    expect((await new FakeBackend({ locked: false, contacts: false }).sharing?.getAccess('household'))?.members).toEqual([]);
    await expect(backend().sharing?.share('household', 'a2', 'read', '')).rejects.toMatchObject({ code: 'changed' });
    await expect(backend().sharing?.shareWithGroup('household', 'family', 'g-parents', ['a3'], 'read')).rejects.toMatchObject({ code: 'changed' });
  });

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

  it('counts vaults, favourites, problems, alerts and the trash in the overview', async () => {
    const overview = await backend().getOverview();
    expect(overview.vaults.find((v) => v.id === 'private')?.itemCount).toBe(5);
    expect(overview.favoriteCount).toBe(2);
    expect(overview.securityAttention).toBe(SECURITY_PROBLEMS);
    expect(overview).toMatchObject({ alerts: 1, alarm: false });
    expect(overview.trashCount).toBe(2);
    expect(overview.allCount).toBe(14);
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
    await fake.setFavorites(['netflix'], true);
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
      signIn: [],
      totpSecret: undefined,
      fields: before.fields.map((field) => ({ id: field.id, kind: field.kind, label: field.label, value: field.value ?? undefined })),
    });
    const after = await fake.getItem('forgejo');
    expect(after).toMatchObject({ title: 'Forgejo neu', notes: null, tags: ['git'], versions: 5 });
    expect(after.totp).not.toBeNull();
    expect(await fake.revealField('forgejo', 'forgejo-f1')).toBe('Tanne-Fluss-Kompass-81');
    await expect(fake.updateItem('forgejo', draft({ title: '' }))).rejects.toMatchObject({ code: 'invalid' });
  });

  it('saves a draft as a new item of the personal vault, with the values it keeps', async () => {
    const fake = backend();
    const before = await fake.getItem('forgejo');
    const password = before.fields.find((f) => f.concealed);
    const fields = [{ id: password?.id ?? null, kind: 'password' as const, label: null, value: undefined }];
    const id = await fake.saveToPersonal('forgejo', draft({ title: 'Kopie', fields }));
    const copy = await fake.getItem(id);
    expect(copy).toMatchObject({ title: 'Kopie', vaultId: 'private', attachments: [] });
    expect(copy.totp).not.toBeNull();
    expect(await fake.revealField(id, copy.fields[0]?.id ?? '')).toBe(await fake.revealField('forgejo', password?.id ?? ''));
    expect((await fake.getItem('forgejo')).title).toBe('Forgejo');
    expect((await fake.getItem(await fake.saveToPersonal(null, draft()))).totp).toBeNull();
    await expect(fake.saveToPersonal('missing', draft())).rejects.toMatchObject({ code: 'not-found' });
  });

  it('accepts a TOTP item without a new secret when one is stored', async () => {
    const fake = backend();
    const id = await fake.createItem('private', draft({ type: 'totp', totpSecret: 'ABC' }));
    await expect(fake.updateItem(id, draft({ type: 'totp' }))).resolves.toBeUndefined();
  });

  it('computes the security report from the health of the live items', async () => {
    const report = await backend().getSecurityReport();
    expect(report).toMatchObject({ exposed: 2, reused: 2, weak: 2, old: 1, totpCapable: 1, passkeyCapable: 1, oneWay: 2, weakWay: 2 });
    expect(report.breachCheck).toMatchObject({ status: 'checked', checked: 6 });
    expect(report.breachCheck.total).toBeGreaterThan(0);
    expect(report.findings.map((f) => `${f.itemId}:${f.category}:${String(f.detail)}`)).toEqual([
      'netflix:passkey-available:0',
      'bank:old:412',
      'bank:weak-way:0',
      'shop:exposed:41220',
      'shop:reused:2',
      'shop:weak:19',
      'shop:totp-available:0',
      'shop:one-way:0',
      'shop:weak-way:0',
      'mail:exposed:41220',
      'mail:reused:2',
      'mail:weak:19',
      'mail:one-way:0',
    ]);
    expect(report.findings.find((f) => f.itemId === 'bank')?.vaultId).toBe('private');
  });

  it('resolves alerts only with their decision and marks the history', async () => {
    const fake = backend();
    const [change] = await fake.getAlerts();
    expect(change).toMatchObject({ kind: 'account-change', decision: 'acknowledge' });
    await expect(fake.resolveAlert('account:7:7', 'accept')).rejects.toMatchObject({ code: 'invalid' });
    await fake.resolveAlert('account:7:7', 'acknowledge');
    expect(await fake.getAlerts()).toEqual([]);
    expect((await fake.getSecurityReport()).events[0]).toMatchObject({ id: '7', isNew: false });
    await expect(fake.resolveAlert('account:7:7', 'acknowledge')).rejects.toMatchObject({ code: 'not-found' });
    expect(await fake.getOverview()).toMatchObject({ alerts: 0, alarm: false });
  });

  it('keeps a transparency alarm while the server still lies', async () => {
    const fake = backend();
    const transparency = fake.transparency as NonNullable<typeof fake.transparency>;
    fake.raiseTransparencyAlarm('split');
    expect(await fake.getOverview()).toMatchObject({ alerts: 2, alarm: true });
    expect((await transparency.getTransparency()).alarm?.kind).toBe('split');
    transparency.lying = true;
    await expect(fake.resolveAlert('transparency-alarm', 'accept')).rejects.toMatchObject({ code: 'integrity' });
    expect((await fake.getAlerts())[0]?.kind).toBe('transparency-alarm');
    transparency.lying = false;
    transparency.set({ conflicts: [{ index: 3, seq: 1, account: 'bob', acknowledged: false }] });
    await fake.resolveAlert('transparency-alarm', 'accept');
    const view = await transparency.getTransparency();
    expect(view.alarm).toBeNull();
    expect(view.conflicts[0]?.acknowledged).toBe(true);
    const without = new FakeBackend({ locked: false, transparency: false });
    without.raiseTransparencyAlarm('rollback');
    await without.resolveAlert('transparency-alarm', 'accept');
  });

  it('sets witnesses within their bounds', async () => {
    const transparency = backend().transparency as NonNullable<FakeBackend['transparency']>;
    const key = fakeKey('w2');
    for (const [keys, k] of [
      [['zz'], 1],
      [[key], 2],
      [[key], 0],
      [[key, key], 1],
      [[], 1],
      [Array.from({ length: 9 }, (_, i) => fakeKey(`w${String(i)}`)), 1],
    ] as const) {
      await expect(transparency.setWitnesses([...keys], k)).rejects.toMatchObject({ code: 'invalid' });
    }
    await transparency.setWitnesses([fakeKey('w1.example'), key, fakeKey('w2', false)], 2);
    const view = await transparency.getTransparency();
    expect(view.witnesses.map((w) => [w.stale, w.at === null])).toEqual([
      [false, false],
      [true, true],
    ]);
    await transparency.setWitnesses([], 0);
    await expect(transparency.confirmGeneration(1)).rejects.toMatchObject({ code: 'invalid' });
    transparency.fail = 'unavailable';
    await expect(transparency.getTransparency()).rejects.toMatchObject({ code: 'unavailable' });
    const locked = new FakeBackend({ locked: true }).transparency as NonNullable<FakeBackend['transparency']>;
    await expect(locked.getTransparency()).rejects.toMatchObject({ code: 'locked' });
  });

  it('deletes the account with its handle and sets the installation up anew', async () => {
    const fake = backend();
    const account = fake.account as NonNullable<typeof fake.account>;
    expect(await account.getAccount()).toEqual({ handle: 'alice', server: 'https://vault.example.org', device: 'Laptop' });
    await expect(account.deleteAccount('bob')).rejects.toMatchObject({ code: 'invalid' });
    account.blockers = [{ kind: 'vault', name: 'Familie', members: 2 }];
    expect(await account.deleteAccount('alice')).toEqual({ deleted: false, blockers: account.blockers, allowedFrom: null, localRemoved: false });
    account.blockers = [];
    account.localLeft = true;
    expect(await account.deleteAccount('alice')).toEqual({ deleted: true, blockers: [], allowedFrom: null, localRemoved: false });
    expect(await fake.getLockState()).toBe('locked');
    expect((await fake.getSetup()).kind).toBe('new');
  });
});

describe('FakeConsent', () => {
  it('pages and accepts every vault of an owner', async () => {
    const consent = new FakeBackend({ locked: false, consent: true }).consent as NonNullable<FakeBackend['consent']>;
    const [first] = consent.vaults as [(typeof consent.vaults)[number]];
    consent.vaults = [first, { ...first, id: 'b' }, { ...first, id: 'c', ownerId: 'other' }];
    consent.pageSize = 2;
    expect(consent.counts()).toEqual({ waiting: 2, moreWaiting: true });
    const page = await consent.getWaitingVaults('');
    expect([page.vaults.length, page.next]).toEqual([2, 'b']);
    expect((await consent.getWaitingVaults('b')).next).toBeNull();
    await expect(consent.acceptVaultOwner('zz', 'mara')).rejects.toMatchObject({ code: 'not-found' });
    await expect(consent.acceptVaultOwner('b', '')).rejects.toMatchObject({ code: 'invalid' });
    await consent.acceptVaultOwner('b', 'mara');
    expect(consent.vaults.map((v) => v.id)).toEqual(['c']);
    const locked = new FakeBackend({ locked: true }).consent as NonNullable<FakeBackend['consent']>;
    await expect(locked.getWaitingVaults('')).rejects.toMatchObject({ code: 'locked' });
  });

  it('starts a new state only for a locked device without one', async () => {
    const fake = new FakeBackend();
    const account = fake.account as NonNullable<typeof fake.account>;
    await expect(account.startNewState()).rejects.toMatchObject({ code: 'invalid' });
    fake.stateMissing = true;
    await expect(fake.unlock()).rejects.toMatchObject({ code: 'state-missing' });
    await account.startNewState();
    await fake.unlock();
    expect((await fake.getSyncStatus()).device).toBe('unconfirmed');
    await expect(account.startNewState()).rejects.toMatchObject({ code: 'invalid' });
  });
});

const snapshot = (partial: Partial<Snapshot> = {}): Snapshot => ({
  type: 'login',
  title: 'A',
  urls: [],
  fields: [],
  notes: null,
  tags: [],
  signIn: [],
  totp: null,
  passkey: null,
  attachments: [],
  trashed: false,
  ...partial,
});

const file = (id: string, name: string) => ({ id, name, mediaType: 'text/plain', size: 1 });

describe('fake diff', () => {
  it('reports nothing for equal snapshots', () => {
    expect(diffSnapshots(snapshot(), snapshot())).toEqual([]);
  });

  it('names path, kind and secrecy of every change in a fixed order', () => {
    const a = snapshot({
      type: null,
      urls: ['https://a.example', 'https://keep.example'],
      fields: [
        { kind: 'password', label: null, value: 'old-1' },
        { kind: 'text', label: 'Raum', value: 'A' },
        { kind: 'text', label: 'Raum', value: 'B' },
        { kind: 'pin', label: null, value: '1' },
      ],
      notes: 'alt',
      tags: ['x'],
      signIn: [],
      totp: 'AAA',
      passkey: null,
      attachments: [file('f1', 'a.txt'), file('f2', 'b.txt')],
      trashed: true,
    });
    const b = snapshot({
      type: 'note',
      title: 'B',
      urls: ['https://keep.example', 'https://b.example'],
      fields: [
        { kind: 'password', label: null, value: 'new-1' },
        { kind: 'text', label: 'Raum', value: 'A' },
        { kind: 'text', label: 'Raum', value: 'C' },
        { kind: 'email', label: null, value: 'e@example.org' },
      ],
      notes: null,
      tags: ['y'],
      signIn: [],
      totp: 'BBB',
      passkey: 'example.org',
      attachments: [file('f1', 'a2.txt'), file('f3', 'c.txt')],
    });
    const entries = diffSnapshots(a, b).map((e) => [e.path, e.kind, e.secret, e.fieldKind, e.label, e.old, e.new]);
    expect(entries).toEqual([
      ['type', 'added', false, null, null, null, 'note'],
      ['title', 'changed', false, null, null, 'A', 'B'],
      ['url', 'removed', false, null, null, 'https://a.example', null],
      ['url', 'added', false, null, null, null, 'https://b.example'],
      ['field', 'changed', true, 'password', null, 'old-1', 'new-1'],
      ['field', 'changed', false, 'text', 'Raum', 'B', 'C'],
      ['field', 'added', false, 'email', null, null, 'e@example.org'],
      ['field', 'removed', true, 'pin', null, '1', null],
      ['notes', 'removed', true, null, null, 'alt', null],
      ['totp', 'changed', true, null, null, null, null],
      ['passkey', 'added', true, null, null, null, null],
      ['tag', 'removed', false, null, null, 'x', null],
      ['tag', 'added', false, null, null, null, 'y'],
      ['attachment', 'changed', false, null, null, 'a.txt', 'a2.txt'],
      ['attachment', 'removed', false, null, null, 'b.txt', null],
      ['attachment', 'added', false, null, null, null, 'c.txt'],
      ['trashed', 'removed', false, null, null, null, null],
    ]);
    expect(diffSnapshots(snapshot({ totp: 'A', passkey: 'x' }), snapshot()).map((e) => `${e.path}:${e.kind}`)).toEqual([
      'totp:removed',
      'passkey:removed',
    ]);
    expect(diffSnapshots(snapshot(), snapshot({ trashed: true })).map((e) => `${e.path}:${e.kind}`)).toEqual(['trashed:added']);
    expect(new Set(diffSnapshots(a, b).map((e) => e.id)).size).toBe(17);
  });
});

describe('FakeBackend transfer', () => {
  it('plans what stays and what to set up again, and writes nothing for a reader that was not shown', async () => {
    const fake = backend();
    const key = (await fake.listItems(query())).find((i) => i.type === 'ssh-key')!;
    const plan = await fake.planTransfer([key.id, 'netflix'], true);
    const targets = new Map(plan.targets.map((t) => [t.vaultId, t]));
    expect(targets.get('household')).toMatchObject({
      blocked: '', steps: [[key.id]], stays: [{ id: 'netflix', reason: 'read-only' }], setup: [{ kind: 'ssh-key', name: key.title }],
    });
    expect(targets.get('streaming')).toMatchObject({ blocked: 'read-only', steps: [], setup: [] });
    const result = await fake.transferItems([key.id], 'household', true, []);
    expect(result).toMatchObject({ code: 'changed', retry: false, items: [{ id: key.id, place: 'source', open: true }] });
    expect((await fake.getItem(key.id)).vaultId).toBe(key.vaultId);
  });
});

describe('FakeBackend trash', () => {
  it('lists trashed items, newest first, with the purge date and write access', async () => {
    const trash = await backend().listTrash();
    expect(trash).toEqual([
      {
        id: 'old-router',
        vaultId: 'private',
        type: 'login',
        title: 'Alter Router',
        trashedAt: '2026-11-17T12:00:00.000Z',
        purgeAt: '2026-12-17T12:00:00.000Z',
        writable: true,
      },
      expect.objectContaining({ id: 'old-streaming', trashedAt: '2026-11-08T12:00:00.000Z', writable: false }),
    ]);
    expect(JSON.stringify(trash)).not.toContain('Regal-Kiefer-Wolke-09');
  });

  it('hides trashed items everywhere else', async () => {
    const fake = backend();
    const titles = (await fake.listItems(query({ text: 'alter' }))).map((item) => item.title);
    expect(titles).toEqual([]);
    await expect(fake.getItem('old-router')).rejects.toMatchObject({ code: 'not-found' });
    await expect(fake.revealField('old-router', 'old-router-f1')).rejects.toMatchObject({ code: 'not-found' });
    await expect(fake.getHistory('old-router')).rejects.toMatchObject({ code: 'not-found' });
  });

  it('moves to the trash, restores and purges with versions', async () => {
    const fake = backend();
    await fake.trashItems(['bank']);
    await expect(fake.getItem('bank')).rejects.toMatchObject({ code: 'not-found' });
    expect((await fake.getOverview()).trashCount).toBe(3);
    expect((await fake.listTrash())[0]).toMatchObject({ id: 'bank', trashedAt: '2026-11-20T12:00:00.000Z' });
    await fake.restoreItem('bank');
    const history = await fake.getHistory('bank');
    expect(history.versions.map((v) => `${v.rev}:${v.change}:${v.changedPaths.join(',')}:${v.current}`)).toEqual([
      '3:restored:trashed:true',
      '2:trashed:trashed:false',
      '1:created::false',
    ]);
    expect((await fake.getItem('bank')).versions).toBe(3);
    await fake.purgeItem('old-router');
    expect((await fake.listTrash()).map((item) => item.id)).toEqual(['old-streaming']);
    await expect(fake.restoreItem('old-router')).rejects.toMatchObject({ code: 'not-found' });
  });

  it('refuses trash writes in read-only vaults and for unknown items', async () => {
    const fake = backend();
    await expect(fake.trashItems(['netflix'])).rejects.toMatchObject({ code: 'invalid' });
    await expect(fake.trashItems(['missing'])).rejects.toMatchObject({ code: 'not-found' });
    await expect(fake.restoreItem('old-streaming')).rejects.toMatchObject({ code: 'invalid' });
    await expect(fake.purgeItem('old-streaming')).rejects.toMatchObject({ code: 'invalid' });
    await expect(fake.purgeItem('bank')).rejects.toMatchObject({ code: 'not-found' });
    expect(await fake.trashItems(['bank', 'netflix'])).toEqual({ kept: [{ id: 'netflix', title: 'Netflix', code: 'write-lost' }] });
  });
});

describe('FakeBackend history', () => {
  it('lists versions newest first with authors and changed paths', async () => {
    const history = await backend().getHistory('forgejo');
    expect(history.withheld).toBe(false);
    expect(history.versions).toEqual([
      { rev: 4, by: 'Sam', change: 'changed', changedPaths: ['field'], current: true },
      { rev: 3, by: 'Sam', change: 'changed', changedPaths: ['field', 'passkey', 'tag'], current: false },
      { rev: 2, by: 'Alex', change: 'changed', changedPaths: ['url', 'notes', 'totp', 'tag'], current: false },
      { rev: 1, by: 'Alex', change: 'created', changedPaths: [], current: false },
    ]);
  });

  it('diffs two versions without secret values and reveals them on request', async () => {
    const fake = backend();
    const diff = await fake.getDiff('forgejo', 1, 4);
    expect(diff.map((e) => `${e.path}:${e.kind}`)).toEqual([
      'url:removed',
      'url:added',
      'field:changed',
      'notes:removed',
      'totp:added',
      'passkey:added',
    ]);
    for (const entry of diff.filter((e) => e.secret)) {
      expect([entry.old, entry.new]).toEqual([null, null]);
    }
    const text = JSON.stringify(diff);
    expect(text).not.toContain('Moos-Laterne-Regal-12');
    expect(text).not.toContain('Tanne-Fluss-Kompass-81');
    expect(text).not.toContain('Admin-Bereich');
    const password = diff.find((e) => e.path === 'field');
    expect(await fake.revealDiffValue('forgejo', 1, 4, password?.id ?? '')).toEqual({
      old: 'Moos-Laterne-Regal-12', // gitleaks:allow (example data)
      new: 'Tanne-Fluss-Kompass-81', // gitleaks:allow (example data)
    });
    const url = diff.find((e) => e.path === 'url');
    expect(await fake.revealDiffValue('forgejo', 1, 4, url?.id ?? '')).toEqual({ old: 'http://git.example.org', new: null });
    for (const path of ['totp', 'passkey']) {
      const entry = diff.find((e) => e.path === path);
      await expect(fake.revealDiffValue('forgejo', 1, 4, entry?.id ?? '')).rejects.toMatchObject({ code: 'invalid' });
    }
    await expect(fake.revealDiffValue('forgejo', 1, 4, 'nope')).rejects.toMatchObject({ code: 'not-found' });
    await expect(fake.getDiff('forgejo', 1, 9)).rejects.toMatchObject({ code: 'not-found' });
  });

  it('reports withheld versions', async () => {
    const fake = backend();
    const history = await fake.getHistory('hypervisor');
    expect(history.withheld).toBe(true);
    expect(history.versions.map((v) => v.rev)).toEqual([3, 2]);
    expect(history.versions[1]?.changedPaths).toEqual(['title', 'url']);
    await expect(fake.getDiff('hypervisor', 1, 3)).rejects.toMatchObject({ code: 'withheld' });
    expect((await fake.getDiff('hypervisor', 2, 3)).map((e) => `${e.path}:${e.kind}`)).toEqual(['url:removed', 'url:added']);
  });

  it('records edits as versions and diffs concealed fields', async () => {
    const fake = backend();
    const before = await fake.getItem('wifi');
    await fake.updateItem('wifi', {
      type: 'note',
      title: 'WLAN',
      urls: [],
      notes: '',
      tags: [],
      signIn: [],
      totpSecret: undefined,
      fields: before.fields.map((f) => ({ id: f.id, kind: f.kind, label: f.label, value: f.value ?? 'Neu-1' })),
    });
    const diff = await fake.getDiff('wifi', 1, 2);
    expect(diff.map((e) => `${e.path}:${e.kind}:${String(e.secret)}:${String(e.label)}`)).toEqual([
      'title:changed:false:null',
      'field:changed:true:Passwort',
    ]);
    expect(await fake.revealDiffValue('wifi', 1, 2, diff[1]?.id ?? '')).toEqual({ old: 'Kiefer-Regal-47', new: 'Neu-1' });
    expect((await fake.getHistory('wifi')).versions[0]).toMatchObject({ rev: 2, by: 'Alex', change: 'changed' });
  });

  it('snapshots a concealed field without a stored value as empty', async () => {
    const data = sampleData(NOW);
    const wifi = data.items.find((item) => item.detail.id === 'wifi');
    delete wifi?.secrets['wifi-f1'];
    const fake = new FakeBackend({ locked: false, now: () => NOW, data });
    await fake.trashItems(['wifi']);
    await fake.restoreItem('wifi');
    const field = (await fake.getDiff('wifi', 1, 3)).find((e) => e.path === 'field');
    expect(await fake.revealDiffValue('wifi', 1, 3, field?.id ?? '')).toEqual({ old: 'Kiefer-Regal-47', new: '' });
  });
});

describe('FakeBackend attachments', () => {
  it('adds deterministic attachments as new versions', async () => {
    const fake = backend();
    const added = await fake.addAttachment('forgejo');
    expect(added).toEqual({ id: 'forgejo-att1', name: 'dokument-1.pdf', mediaType: 'application/pdf', size: 150_000 });
    expect((await fake.addAttachment('forgejo'))?.name).toBe('dokument-2.pdf');
    const item = await fake.getItem('forgejo');
    expect(item.attachments.map((a) => a.name)).toEqual(['dokument-1.pdf', 'dokument-2.pdf']);
    expect(item.versions).toBe(6);
    expect((await fake.getDiff('forgejo', 4, 6)).map((e) => `${e.path}:${e.kind}:${String(e.new)}`)).toEqual([
      'attachment:added:dokument-1.pdf',
      'attachment:added:dokument-2.pdf',
    ]);
  });

  it('returns null and false when the user cancels the file dialogs', async () => {
    const fake = backend();
    fake.cancelDialogs = true;
    expect(await fake.addAttachment('forgejo')).toBeNull();
    expect(await fake.saveAttachment('insurance', 'insurance-police-hausrat.pdf')).toBe(false);
    expect(fake.saved).toEqual([]);
    expect((await fake.getItem('forgejo')).versions).toBe(4);
  });

  it('saves and removes attachments', async () => {
    const fake = backend();
    expect(await fake.saveAttachment('insurance', 'insurance-police-hausrat.pdf')).toBe(true);
    expect(fake.saved).toEqual([{ itemId: 'insurance', attachmentId: 'insurance-police-hausrat.pdf' }]);
    await expect(fake.saveAttachment('insurance', 'nope')).rejects.toMatchObject({ code: 'not-found' });
    fake.setFailure('saveAttachment', 'withheld');
    await expect(fake.saveAttachment('insurance', 'insurance-police-hausrat.pdf')).rejects.toMatchObject({ code: 'withheld' });
    await fake.removeAttachment('insurance', 'insurance-police-hausrat.pdf');
    const item = await fake.getItem('insurance');
    expect(item.attachments.map((a) => a.name)).toEqual(['schadensfoto.jpg']);
    expect(item.versions).toBe(2);
    expect((await fake.getDiff('insurance', 1, 2)).map((e) => `${e.path}:${e.kind}:${String(e.old)}`)).toEqual([
      'attachment:removed:police-hausrat.pdf',
    ]);
    await expect(fake.removeAttachment('insurance', 'nope')).rejects.toMatchObject({ code: 'not-found' });
  });

  it('removes a passkey once and keeps it in the history', async () => {
    const fake = backend();
    const { versions, title } = await fake.getItem('forgejo');
    await fake.removePasskey('forgejo');
    expect(await fake.getItem('forgejo')).toMatchObject({ passkey: null, title, versions: versions + 1 });
    expect((await fake.getDiff('forgejo', versions, versions + 1)).map((e) => `${e.path}:${e.kind}`)).toEqual(['passkey:removed']);
    expect((await fake.listItems(query({ filter: 'passkey' }))).map((item) => [item.title, item.badges])).toEqual([
      ['Bank', expect.arrayContaining(['passkey'])],
    ]);
    await expect(fake.removePasskey('forgejo')).rejects.toMatchObject({ code: 'not-found' });
  });

  it('refuses attachments for read-only vaults, TOTP items and unknown types', async () => {
    const fake = backend();
    await expect(fake.addAttachment('netflix')).rejects.toMatchObject({ code: 'invalid' });
    await expect(fake.removeAttachment('netflix', 'x')).rejects.toMatchObject({ code: 'invalid' });
    await expect(fake.addAttachment('future')).rejects.toMatchObject({ code: 'invalid' });
    const id = await fake.createItem('private', draft({ type: 'totp', totpSecret: 'ABC' }));
    await expect(fake.addAttachment(id)).rejects.toMatchObject({ code: 'invalid' });
    expect((await fake.getHistory(id)).versions).toEqual([
      { rev: 1, by: 'Alex', change: 'created', changedPaths: [], current: true },
    ]);
  });
});

describe('FakeBackend setup and sync', () => {
  it('pairs only a new installation with complete input', async () => {
    const fake = new FakeBackend({ setup: 'new', now: () => NOW });
    expect(await fake.getSetup()).toEqual({ kind: 'new', keyStore: 'secret-service', code: null, accounts: [] });
    for (const request of [
      { server: 'http://x', handle: 'a', deviceName: 'd', rpId: '' },
      { server: 'https://x', handle: ' ', deviceName: 'd', rpId: '' },
      { server: 'https://x', handle: 'a', deviceName: '', rpId: '' },
    ]) {
      await expect(fake.startPairing(request)).rejects.toMatchObject({ code: 'invalid' });
    }
    await expect(fake.awaitPairing()).rejects.toMatchObject({ code: 'invalid' });
    expect(() => {
      fake.approvePairing();
    }).toThrow('no pairing waits');
    const { code } = await fake.startPairing({ server: 'https://x', handle: 'a', deviceName: 'd', rpId: '' });
    expect((await fake.getSetup()).code).toBe(code);
    await expect(fake.startPairing({ server: 'https://x', handle: 'a', deviceName: 'd', rpId: '' })).rejects.toMatchObject({
      code: 'invalid',
    });
    const wait = fake.awaitPairing();
    await expect(fake.awaitPairing()).rejects.toMatchObject({ code: 'invalid' });
    await fake.cancelPairing();
    await expect(wait).rejects.toMatchObject({ code: 'cancelled' });
    expect((await fake.getSetup()).kind).toBe('new');
    await fake.cancelPairing(); // nothing to cancel
    await expect(new FakeBackend({ setup: 'new', keyStore: null }).startPairing({ server: 'https://x', handle: 'a', deviceName: 'd', rpId: '' })).rejects.toMatchObject({ code: 'unavailable' });
  });

  it('reports and refreshes the sync status while unlocked', async () => {
    const fake = backend(true);
    await expect(fake.getSyncStatus()).rejects.toMatchObject({ code: 'locked' });
    await fake.unlock();
    expect((await fake.getSyncStatus()).state).toBe('ok');
    const status = await fake.syncNow();
    expect(status.lastSync).toBe(new Date(NOW).toISOString());
  });
});
