import type { ContactView } from './contacts-types';
import type { ExposedItem, RemovalPreview, SharingBackend, VaultAccess, VaultMember, VaultRead, VaultRole } from './sharing-types';
import { BackendError, type BackendErrorCode, type ItemSummary, type VaultSummary } from './types';

/** What the sample sharing needs from the FakeBackend. */
export interface SharingHost {
  locked: () => boolean;
  now: () => number;
  /** The vaults of the overview; a new vault is appended. */
  vaults: () => VaultSummary[];
  contacts: () => ContactView[];
  items: (vaultId: string) => ItemSummary[];
}

type Shape = Pick<VaultAccess, 'owner' | 'manage' | 'role' | 'machines'> & { members: Record<string, VaultRole> };

const OWN: Shape = { owner: '', manage: true, role: 'admin', machines: 0, members: {} };

const PARENTS = { orgId: 'family', groupId: 'g-parents', name: 'Eltern', org: 'Familie', members: ['a3', 'a4'] };

const person = ({ accountId, name, pin }: ContactView) => ({ accountId, name, pin });

/** In-memory SharingBackend for tests and the preview, with the sample contacts and one group. */
export class FakeSharing implements SharingBackend {
  /** Test hook: the next call rejects with this code. */
  fail: BackendErrorCode | null = null;
  /** Test hook: what previewRemoval shows. */
  preview: RemovalPreview = { changes: [], unknown: false };

  private readonly shapes: Record<string, Shape> = {
    household: { ...OWN, members: { a2: 'write', a3: 'read' } },
    streaming: { owner: 'Mia', manage: false, role: 'read', machines: 0, members: { a2: 'admin' } },
    infra: { ...OWN, owner: 'Team Infrastruktur', members: { a2: 'admin' } },
    dev: { ...OWN, owner: 'Team Infrastruktur' },
    homelab: { ...OWN, machines: 2 },
  };
  private counter = 0;

  constructor(private readonly host: SharingHost) {}

  private call<T>(run: () => T): Promise<T> {
    return new Promise((resolve) => {
      if (this.host.locked()) {
        throw new BackendError('locked');
      }
      if (this.fail !== null) {
        const code = this.fail;
        this.fail = null;
        throw new BackendError(code);
      }
      resolve(run());
    });
  }

  private vault(id: string): { name: string; shape: Shape } {
    const vault = this.host.vaults().find((v) => v.id === id);
    if (vault === undefined) {
      throw new BackendError('not-found');
    }
    this.shapes[id] ??= { ...OWN, members: {} };
    return { name: vault.name, shape: this.shapes[id] };
  }

  createVault(name: string, kind: 'shared' | 'secrets', orgId: string): Promise<string> {
    return this.call(() => {
      if (/[/@]/.test(name) || this.host.vaults().some((v) => v.name === name)) {
        throw new BackendError('name-taken');
      }
      this.counter += 1;
      const id = `new-${String(this.counter)}`;
      const own = kind === 'shared' ? 'family' : 'secrets';
      this.host.vaults().push({ id, name, section: orgId === '' ? own : 'team', color: 'teal', itemCount: 0, writable: true });
      this.shapes[id] = { ...OWN, owner: orgId === '' ? '' : 'Team Infrastruktur', members: {} };
      return id;
    });
  }

  getAccess(vaultId: string): Promise<VaultAccess> {
    return this.call(() => {
      const { name, shape } = this.vault(vaultId);
      const { members: roles, ...rest } = shape;
      const contacts = this.host.contacts();
      const members: VaultMember[] = contacts
        .filter((c) => c.accountId in roles)
        .map((c) => ({ ...person(c), role: roles[c.accountId] as VaultRole, until: null }));
      const { members: parents, ...group } = PARENTS;
      return {
        ...rest,
        name,
        members,
        candidates: shape.manage ? contacts.filter((c) => !(c.accountId in roles)).map(person) : [],
        groups: shape.manage
          ? [{ ...group, people: contacts.filter((c) => parents.includes(c.accountId)).map(person), holding: parents.filter((id) => id in roles) }]
          : [],
      };
    });
  }

  share(vaultId: string, accountId: string, role: VaultRole): Promise<void> {
    return this.call(() => {
      const { shape } = this.vault(vaultId);
      if (accountId in shape.members) {
        throw new BackendError('changed');
      }
      shape.members[accountId] = role;
    });
  }

  shareWithGroup(vaultId: string, _orgId: string, _groupId: string, accountIds: string[], role: VaultRole): Promise<void> {
    return this.call(() => {
      const roles = this.vault(vaultId).shape.members;
      if (PARENTS.members.some((id) => !accountIds.includes(id))) {
        throw new BackendError('changed');
      }
      for (const id of PARENTS.members) {
        roles[id] ??= role;
      }
    });
  }

  previewRemoval(): Promise<RemovalPreview> {
    return this.call(() => structuredClone(this.preview));
  }

  remove(vaultId: string, accountIds: string[]): Promise<ExposedItem[]> {
    return this.call(() => {
      const { shape } = this.vault(vaultId);
      shape.members = Object.fromEntries(Object.entries(shape.members).filter(([id]) => !accountIds.includes(id)));
      return this.host.items(vaultId).map(({ title, type }) => ({ title, type: type ?? '', keyType: '', fingerprint: '', line: '' }));
    });
  }

  getReads(vaultId: string): Promise<VaultRead[]> {
    return this.call(() => {
      const at = (minutes: number) => new Date(this.host.now() - minutes * 60_000).toISOString();
      const read = { machine: false, kind: 'item' } as const;
      return [
        ...this.host.items(vaultId).map(({ title }) => ({ ...read, at: at(12), who: 'Mara', title })),
        { ...read, at: at(12), who: 'Mara', kind: 'vault-envelope', title: '' },
        { ...read, at: at(90), who: '7c1f09aa', machine: true, kind: 'attachment-chunk', title: 'b1' },
      ];
    });
  }
}
