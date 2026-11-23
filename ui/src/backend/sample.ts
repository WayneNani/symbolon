import type {
  FieldKind,
  FieldView,
  ItemBadge,
  ItemDetail,
  ItemType,
  SecurityAlert,
  SecurityEvent,
  DeviceView,
  SharingState,
  VaultSummary,
} from './types';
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
}

export interface FakeSecurity {
  passkeyCapable: number;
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

interface Spec {
  id: string;
  vaultId: string;
  type: ItemType | null;
  title: string;
  subtitle: string;
  fields?: [FieldKind, string, string?][];
  urls?: string[];
  notes?: string;
  tags?: string[];
  badges?: ItemBadge[];
  totp?: string;
  passkey?: string;
  favorite?: boolean;
  sharing?: SharingState;
  versions?: number;
  lastUsed?: number;
  by?: string;
  attachments?: string[];
}

const DAY = 86_400_000;

/** Builds a FakeItem; concealed values are split off into `secrets`. */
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
  return {
    subtitle: spec.subtitle,
    badges: spec.badges ?? [],
    secrets,
    totpSecret: spec.totp ?? null,
    lastUsed: spec.lastUsed ?? 0,
    detail: {
      id: spec.id,
      vaultId: spec.vaultId,
      type: spec.type,
      title: spec.title,
      urls: spec.urls ?? [],
      fields,
      notes: spec.notes ?? null,
      tags: spec.tags ?? [],
      totp: spec.totp === undefined ? null : { issuer: spec.title, account: null },
      passkey:
        spec.passkey === undefined
          ? null
          : { rpId: spec.passkey, userName: null, lastUsed: new Date(now - DAY / 4).toISOString() },
      attachments: (spec.attachments ?? []).map((name, index) => ({ id: `${spec.id}-a${index}`, name, size: 2048 })),
      favorite: spec.favorite ?? false,
      sharing: spec.sharing ?? { kind: 'private' },
      versions: spec.versions ?? 1,
      lastModified: { by: spec.by ?? 'Alex', device: 'Laptop', at: new Date(now - 2 * DAY).toISOString() },
    },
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
      urls: ['https://git.example.org'],
      totp: 'JBSWY3DPEHPK3PXP',
      passkey: 'git.example.org',
      badges: ['passkey', '2fa'],
      favorite: true,
      sharing: { kind: 'group', name: 'Infrastruktur', members: 5 },
      versions: 4,
      lastUsed: now - 600_000,
      by: 'Sam',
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
      urls: ['https://online-banking.example'],
      totp: 'MFRGGZDFMZTWQ2LK',
      passkey: 'online-banking.example',
      badges: ['passkey', '2fa'],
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
      urls: ['https://shop.example'],
      badges: ['exposed', 'weak'],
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
      urls: ['https://mail.example.org'],
      badges: ['reused', 'weak'],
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
      attachments: ['backup-01.key'],
    },
    {
      id: 'future',
      vaultId: 'dev',
      type: null,
      title: 'Neuer Eintragstyp',
      subtitle: 'von einer neueren Version angelegt',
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
      passkeyCapable: 27,
      recoveryCodes: { remaining: 6, total: 8 },
      alerts: [{ id: 'alert-1', kind: 'new-passkey', name: 'iCloud-Schlüsselbund', at: new Date(now - 3_600_000).toISOString() }],
      devices: [
        { id: 'laptop', name: 'Laptop', kind: 'desktop', keyStorage: 'tpm', current: true, lastSeen: null, status: 'active' },
        {
          id: 'phone',
          name: 'iPhone',
          kind: 'phone',
          keyStorage: 'secure-enclave',
          current: false,
          lastSeen: new Date(now - 3_600_000).toISOString(),
          status: 'active',
        },
        {
          id: 'yubikey',
          name: 'YubiKey 5C',
          kind: 'security-key',
          keyStorage: 'prf-device-bound',
          current: false,
          lastSeen: null,
          status: 'active',
        },
        {
          id: 'icloud',
          name: 'iCloud-Schlüsselbund',
          kind: 'synced-passkey',
          keyStorage: 'prf-synced',
          current: false,
          lastSeen: null,
          status: 'review',
        },
      ],
      events: [
        { id: 'e1', kind: 'passkey-added', subject: 'iCloud-Schlüsselbund', at: new Date(now - 3_600_000).toISOString(), isNew: true },
        { id: 'e2', kind: 'group-joined', subject: 'Infrastruktur', at: new Date(now - DAY).toISOString(), isNew: false },
        { id: 'e3', kind: 'identity-verified', subject: 'Mia', at: new Date(now - 4 * DAY).toISOString(), isNew: false },
        { id: 'e4', kind: 'device-paired', subject: 'iPhone', at: new Date(now - 10 * DAY).toISOString(), isNew: false },
      ],
    },
  };
}
