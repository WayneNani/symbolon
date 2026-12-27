import type { ExposedItem, RemovalPreview, SharingBackend, VaultAccess, VaultRead, VaultRole } from './sharing-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** SharingBackend over the Wails bindings (spec/05 §8). */
export class WailsSharing implements SharingBackend {
  constructor(private readonly call: Call) {}

  createVault(name: string, kind: 'shared' | 'secrets', orgId: string): Promise<string> {
    return this.call('CreateVault', name, kind, orgId);
  }
  getAccess(vaultId: string): Promise<VaultAccess> {
    return this.call('GetVaultAccess', vaultId);
  }
  share(vaultId: string, accountId: string, role: VaultRole): Promise<void> {
    return this.call('ShareVault', vaultId, accountId, role);
  }
  shareWithGroup(vaultId: string, orgId: string, groupId: string, accountIds: string[], role: VaultRole): Promise<void> {
    return this.call('ShareVaultWithGroup', vaultId, orgId, groupId, accountIds, role);
  }
  previewRemoval(vaultId: string, accountIds: string[]): Promise<RemovalPreview> {
    return this.call('PreviewUnshare', vaultId, accountIds);
  }
  remove(vaultId: string, accountIds: string[]): Promise<ExposedItem[]> {
    return this.call('UnshareVault', vaultId, accountIds);
  }
  getReads(vaultId: string): Promise<VaultRead[]> {
    return this.call('GetVaultReads', vaultId);
  }
}
