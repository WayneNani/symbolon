import type {
  BreachCheckStatus,
  FieldKind,
  FieldView,
  ItemBadge,
  ItemDetail,
  ItemType,
  SecurityAlert,
  SecurityEvent,
  DeviceView,
  SharingState,
  SignInWay,
  VaultSummary,
} from './types';
import type { FakeVersion, Snapshot } from './fake-history';
import { isConcealedKind } from './schema';

/** An item as the fake stores it: the detail without concealed values plus the concealed values separately. */
export interface FakeItem {
  detail: ItemDetail;
  subtitle: string;
  badges: ItemBadge[];
  /** Concealed values by field id. */
  secrets: Record<string, string>;
  totpSecret: string | null;
  /** Milliseconds since the epoch; 0 = never used. */
  lastUsed: number;
  /** Milliseconds since the epoch of the move to the trash; null for live items. */
  trashedAt: number | null;
  /** Every version, oldest first, with the whole plaintext (secret values stay inside the fake). */
  history: FakeVersion[];
  /** The "server" withholds this many of the oldest versions (spec 04 HI-4). */
  withheld: number;
  /** What the health check (spec/10) reports for the item. */
  health: FakeHealth;
}

/** Health findings of a fake item; absent values mean nothing to report. */
export interface FakeHealth {
  exposed?: number;
  reused?: number;
  /** Estimated bits of a weak password. */
  weakBits?: number;
  /** Days since the last password change of an old password. */
  oldDays?: number;
  totpAvailable?: boolean;
  passkeyAvailable?: boolean;
}

export interface FakeSecurity {
  /** State of the breach check and the passwords checked; the total is the number of password fields. */
  breachCheck: { status: BreachCheckStatus; checked: number };
  recoveryCodes: { remaining: number; total: number };
  alerts: SecurityAlert[];
  devices: DeviceView[];
  events: SecurityEvent[];
}

export interface FakeData {
  vaults: VaultSummary[];
  items: FakeItem[];
  security: FakeSecurity;
}

/** [name, media type, size in bytes]; the attachment id is derived from the item id and the name. */
type AttachmentSpec = [string, string, number];

/** The content of a version; null removes notes, TOTP or passkey in an earlier version. */
interface Content {
  title?: string;
  fields?: [FieldKind, string, string?][];
  urls?: string[];
  notes?: string | null;
  tags?: string[];
  totp?: string | null;
  passkey?: string | null;
  signIn?: SignInWay[];
  attachments?: AttachmentSpec[];
}

/** An earlier version: who wrote it and how it differed from the current content. */
interface Earlier {
  by: string;
  content: Content;
}

interface Spec extends Content {
  id: string;
  vaultId: string;
  type: ItemType | null;
  title: string;
  subtitle: string;
  badges?: ItemBadge[];
  favorite?: boolean;
  sharing?: SharingState;
  lastUsed?: number;
  by?: string;
  /** Earlier versions, oldest first; the spec itself is the newest content. */
  earlier?: Earlier[];
  /** Moved to the trash this many days ago (by `by`), as a version of its own. */
  trashedDaysAgo?: number;
  withheld?: number;
  health?: FakeHealth;
}

const DAY = 86_400_000;

/** Builds a FakeItem with its history; concealed values are split off into `secrets`. */
export function fakeItem(spec: Spec, now: number): FakeItem {
  const secrets: Record<string, string> = {};
  const fields: FieldView[] = (spec.fields ?? []).map(([kind, value, label], index) => {
    const id = `${spec.id}-f${index}`;
    const concealed = isConcealedKind(kind);
    if (concealed) {
      secrets[id] = value;
    }
    return { id, kind, label: label ?? null, concealed, value: concealed ? null : value };
  });
  const by = spec.by ?? 'Alex';
  const contents: Earlier[] = [...(spec.earlier ?? []), { by, content: {} }];
  const history: FakeVersion[] = contents.map((version, index) => ({
    rev: index + 1,
    by: version.by,
    change: index === 0 ? 'created' : 'changed',
    snapshot: snapshotOf(spec, version.content),
  }));
  const trashedAt = spec.trashedDaysAgo === undefined ? null : now - spec.trashedDaysAgo * DAY;
  if (trashedAt !== null) {
    history.push({ rev: history.length + 1, by, change: 'trashed', snapshot: { ...snapshotOf(spec, {}), trashed: true } });
  }
  const totp = spec.totp ?? null;
  const passkey = spec.passkey ?? null;
  return {
    subtitle: spec.subtitle,
    badges: spec.badges ?? [],
    secrets,
    totpSecret: totp,
    lastUsed: spec.lastUsed ?? 0,
    trashedAt,
    history,
    withheld: spec.withheld ?? 0,
    health: spec.health ?? {},
    detail: {
      id: spec.id,
      vaultId: spec.vaultId,
      type: spec.type,
      title: spec.title,
      urls: spec.urls ?? [],
      fields,
      notes: spec.notes ?? null,
      tags: spec.tags ?? [],
      signIn: spec.signIn ?? [],
      totp: totp === null ? null : { issuer: spec.title, account: null },
      passkey: passkey === null ? null : { rpId: passkey, userName: fields.find(({ kind }) => kind === 'username')?.value ?? null },
      attachments: attachments(spec.id, spec.attachments),
      favorite: spec.favorite ?? false,
      sharing: spec.sharing ?? { kind: 'private' },
      versions: history.length,
      lastModified: { by, device: 'Laptop', at: new Date(trashedAt ?? now - 2 * DAY).toISOString() },
    },
  };
}

function attachments(itemId: string, specs: AttachmentSpec[] = []) {
  return specs.map(([name, mediaType, size]) => ({ id: `${itemId}-${name}`, name, mediaType, size }));
}

/** The snapshot of the spec's content with the differences of an earlier version applied. */
function snapshotOf(spec: Spec, content: Content): Snapshot {
  const merged: Content = { ...spec, ...content };
  return {
    type: spec.type,
    title: content.title ?? spec.title,
    urls: merged.urls ?? [],
    fields: (merged.fields ?? []).map(([kind, value, label]) => ({ kind, label: label ?? null, value })),
    notes: merged.notes ?? null,
    tags: merged.tags ?? [],
    signIn: merged.signIn ?? [],
    totp: merged.totp ?? null,
    passkey: merged.passkey ?? null,
    attachments: attachments(spec.id, merged.attachments),
    trashed: false,
  };
}

/** Sample data in the spirit of docs/design/mockups.html. Names and hosts are examples (example.org). */
export function sampleData(now: number): FakeData {
  const specs: Spec[] = [
    {
      id: 'forgejo',
      vaultId: 'infra',
      type: 'login',
      title: 'Forgejo',
      subtitle: 'git.example.org · alex',
      fields: [
        ['username', 'alex'],
        ['password', 'Tanne-Fluss-Kompass-81'], // gitleaks:allow (example data)
      ],
      signIn: [
        { kind: 'security-key', where: 'YubiKey A' },
        { kind: 'security-key', where: 'YubiKey B' },
      ],
      urls: ['https://git.example.org'],
      totp: 'JBSWY3DPEHPK3PXP',
      passkey: 'git.example.org',
      badges: ['passkey', '2fa'],
      favorite: true,
      sharing: { kind: 'group', name: 'Infrastruktur', members: 5 },
      lastUsed: now - 600_000,
      by: 'Sam',
      earlier: [
        {
          by: 'Alex',
          content: {
            fields: [
              ['username', 'alex'],
              ['password', 'Moos-Laterne-Regal-12'], // gitleaks:allow (example data)
            ],
            urls: ['http://git.example.org'],
            totp: null,
            passkey: null,
            notes: 'Zugang für den Admin-Bereich',
          },
        },
        {
          by: 'Alex',
          content: {
            fields: [
              ['username', 'alex'],
              ['password', 'Moos-Laterne-Regal-12'], // gitleaks:allow (example data)
            ],
            passkey: null,
            tags: ['git'],
          },
        },
        {
          by: 'Sam',
          content: {
            fields: [
              ['username', 'alex'],
              ['password', 'Fluss-Anker-Wolke-55'], // gitleaks:allow (example data)
            ],
          },
        },
      ],
    },
    {
      id: 'hypervisor',
      vaultId: 'infra',
      type: 'login',
      title: 'Hypervisor',
      subtitle: 'hv.example.org · root@pam',
      fields: [
        ['username', 'root@pam'],
        ['password', 'Gletscher-Moos-Laterne-17'], // gitleaks:allow (example data)
      ],
      urls: ['https://hv.example.org:8006'],
      totp: 'KRSXG5CTMVRXEZLU',
      badges: ['2fa'],
      sharing: { kind: 'group', name: 'Infrastruktur', members: 5 },
      lastUsed: now - DAY,
      earlier: [
        { by: 'Sam', content: { title: 'Proxmox' } },
        { by: 'Sam', content: { urls: ['https://hv.example.org'] } },
      ],
      withheld: 1,
    },
    {
      id: 'netflix',
      vaultId: 'streaming',
      type: 'login',
      title: 'Netflix',
      subtitle: 'Familie · Streaming',
      fields: [
        ['email', 'familie@example.org'],
        ['password', 'Popcorn-Sofa-Abend-22'],
      ],
      urls: ['https://www.netflix.com'],
      badges: ['shared'],
      health: { passkeyAvailable: true },
      sharing: { kind: 'vault', members: 4 },
    },
    {
      id: 'bank',
      vaultId: 'private',
      type: 'login',
      title: 'Bank',
      subtitle: 'online-banking.example',
      fields: [
        ['username', 'alex.beispiel'],
        ['password', 'Anker-Wolke-Zitrone-63'], // gitleaks:allow (example data)
        ['pin', '4711', 'Telefon-PIN'],
      ],
      signIn: [
        { kind: 'passkey', where: 'YubiKey A' },
        { kind: 'phone', where: 'Handy' },
      ],
      urls: ['https://online-banking.example'],
      totp: 'MFRGGZDFMZTWQ2LK',
      passkey: 'online-banking.example',
      badges: ['passkey', '2fa', 'old'],
      health: { oldDays: 412 },
      favorite: true,
      lastUsed: now - 3 * DAY,
    },
    {
      id: 'shop',
      vaultId: 'private',
      type: 'login',
      title: 'Shop-Konto',
      subtitle: 'alex@example.org',
      fields: [
        ['email', 'alex@example.org'],
        ['password', 'sommer2019'],
      ],
      signIn: [{ kind: 'email', where: 'Postfach' }],
      urls: ['https://shop.example'],
      badges: ['exposed', 'reused', 'weak'],
      health: { exposed: 41_220, reused: 2, weakBits: 19, totpAvailable: true },
    },
    {
      id: 'mail',
      vaultId: 'private',
      type: 'login',
      title: 'Mail',
      subtitle: 'mail.example.org · alex',
      fields: [
        ['username', 'alex'],
        ['password', 'sommer2019'],
      ],
      signIn: [{ kind: 'passkey', where: 'YubiKey A' }],
      urls: ['https://mail.example.org'],
      badges: ['exposed', 'reused', 'weak'],
      health: { exposed: 41_220, reused: 2, weakBits: 19 },
    },
    {
      id: 'wifi',
      vaultId: 'household',
      type: 'note',
      title: 'WLAN Zuhause',
      subtitle: 'Familie · Haushalt',
      fields: [
        ['text', 'Zuhause-5G', 'Netzwerk'],
        ['hidden', 'Kiefer-Regal-47', 'Passwort'],
      ],
      sharing: { kind: 'vault', members: 4 },
    },
    {
      id: 'deploy-key',
      vaultId: 'infra',
      type: 'ssh-key',
      title: 'SSH deploy-key',
      subtitle: 'ed25519 · Infrastruktur',
      fields: [
        ['ssh-public-key', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyKey deploy@web-01'],
        ['ssh-private-key', '-----BEGIN OPENSSH PRIVATE KEY-----\nexample-only\n-----END OPENSSH PRIVATE KEY-----'],
      ],
      sharing: { kind: 'group', name: 'Infrastruktur', members: 5 },
    },
    {
      id: 'insurance',
      vaultId: 'household',
      type: 'note',
      title: 'Versicherung',
      subtitle: 'Notiz · Haushalt',
      notes: 'Hausrat und Haftpflicht\nVertragsnummer siehe Ordner im Arbeitszimmer.',
      badges: ['old'],
      tags: ['Verträge'],
      attachments: [
        ['police-hausrat.pdf', 'application/pdf', 482_133],
        ['schadensfoto.jpg', 'image/jpeg', 1_843_200],
      ],
    },
    {
      id: 'card',
      vaultId: 'private',
      type: 'card',
      title: 'Kreditkarte',
      subtitle: 'Visa · •••• 4242',
      fields: [
        ['card-holder', 'Alex Beispiel'],
        ['card-number', '4242 4242 4242 4242'],
        ['card-expiry', '12/29'],
        ['card-cvv', '123'],
      ],
    },
    {
      id: 'identity',
      vaultId: 'private',
      type: 'identity',
      title: 'Alex Beispiel',
      subtitle: 'Identität',
      fields: [
        ['given-name', 'Alex'],
        ['family-name', 'Beispiel'],
        ['email', 'alex@example.org'],
        ['address', 'Musterweg 1\n12345 Beispielstadt'],
      ],
    },
    {
      id: 'runner-token',
      vaultId: 'homelab',
      type: 'api-key',
      title: 'Forgejo Runner Token',
      subtitle: 'Secret · homelab/prod',
      fields: [['api-key', 'example-runner-token-5b1f']],
      urls: ['https://git.example.org'],
    },
    {
      id: 'backup-key',
      vaultId: 'homelab',
      type: 'file',
      title: 'Backup-Schlüssel',
      subtitle: 'Datei · homelab',
      attachments: [['backup-01.key', 'application/octet-stream', 2048]],
    },
    {
      id: 'future',
      vaultId: 'dev',
      type: null,
      title: 'Neuer Eintragstyp',
      subtitle: 'von einer neueren Version angelegt',
    },
    {
      id: 'old-router',
      vaultId: 'private',
      type: 'login',
      title: 'Alter Router',
      subtitle: 'router.example · admin',
      fields: [
        ['username', 'admin'],
        ['password', 'Regal-Kiefer-Wolke-09'], // gitleaks:allow (example data)
      ],
      urls: ['http://router.example'],
      trashedDaysAgo: 3,
    },
    {
      id: 'old-streaming',
      vaultId: 'streaming',
      type: 'login',
      title: 'Alter Streamingdienst',
      subtitle: 'Familie · Streaming',
      fields: [
        ['email', 'familie@example.org'],
        ['password', 'Kino-Sessel-Abend-31'], // gitleaks:allow (example data)
      ],
      by: 'Mia',
      trashedDaysAgo: 12,
    },
  ];
  return {
    vaults: [
      { id: 'private', name: 'Privat', section: 'personal', color: 'blue', itemCount: 0, writable: true },
      { id: 'household', name: 'Haushalt', section: 'family', color: 'orange', itemCount: 0, writable: true },
      { id: 'streaming', name: 'Streaming', section: 'family', color: 'purple', itemCount: 0, writable: false },
      { id: 'infra', name: 'Infrastruktur', section: 'team', color: 'green', itemCount: 0, writable: true },
      { id: 'dev', name: 'Entwicklung', section: 'team', color: 'yellow', itemCount: 0, writable: true },
      { id: 'homelab', name: 'homelab', section: 'secrets', color: 'teal', itemCount: 0, writable: true },
    ],
    items: specs.map((spec) => fakeItem(spec, now)),
    security: {
      breachCheck: { status: 'checked', checked: 6 },
      recoveryCodes: { remaining: 6, total: 8 },
      alerts: [
        {
          id: 'account:7:7',
          kind: 'account-change',
          severity: 'warning',
          name: 'iPhone',
          vault: null,
          detail: '',
          changes: [{ seq: 7, type: 'add-authority', subject: 'iCloud-Schlüsselbund', kind: 'passkey' }],
          at: new Date(now - 3_600_000).toISOString(),
          until: null,
          own: null,
          named: null,
          entries: [],
          request: null,
          decision: 'acknowledge',
        },
      ],
      devices: [
        { id: 'laptop', name: 'Laptop', registered: '', kind: 'device', keyStorage: 'hardware', current: true, lastSeen: null, status: 'active' },
        {
          id: 'phone',
          name: 'iPhone',
          registered: '',
          kind: 'device',
          keyStorage: 'hardware',
          current: false,
          lastSeen: new Date(now - 3_600_000).toISOString(),
          status: 'active',
        },
        {
          id: 'yubikey',
          name: 'YubiKey 5C',
          registered: '',
          kind: 'security-key',
          keyStorage: 'prf-device-bound',
          current: false,
          lastSeen: null,
          status: 'active',
        },
        {
          id: 'icloud',
          name: 'iCloud-Schlüsselbund',
          registered: '',
          kind: 'synced-passkey',
          keyStorage: 'prf-synced',
          current: false,
          lastSeen: null,
          status: 'review',
        },
      ],
      events: [
        {
          id: '7',
          kind: 'add-authority',
          authorityKind: 'passkey',
          subject: 'iCloud-Schlüsselbund',
          at: new Date(now - 3_600_000).toISOString(),
          isNew: true,
        },
        { id: '6', kind: 'rotate', authorityKind: '', subject: 'Laptop', at: new Date(now - DAY).toISOString(), isNew: false },
        { id: '5', kind: 'remove-authority', authorityKind: 'device', subject: 'Altes Tablet', at: new Date(now - DAY).toISOString(), isNew: false },
        { id: '2', kind: 'add-authority', authorityKind: 'device', subject: 'iPhone', at: new Date(now - 10 * DAY).toISOString(), isNew: false },
      ],
    },
  };
}
