import type {
  ExposedItem,
  OwnAccessRequest,
  RemovalPreview,
  SharingBackend,
  VaultAccess,
  VaultRead,
  VaultRelease,
  VaultRole,
} from './sharing-types';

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
  share(vaultId: string, accountId: string, role: VaultRole, until: string): Promise<void> {
    return this.call('ShareVault', vaultId, accountId, role, until);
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
  setUpEmergencyAccess(vaultId: string, accountId: string, role: VaultRole, wait: number, duration: number): Promise<void> {
    return this.call('SetUpBreakGlass', vaultId, accountId, role, wait, duration);
  }
  endEmergencyAccess(vaultId: string, accountId: string): Promise<ExposedItem[]> {
    return this.call('EndBreakGlass', vaultId, accountId);
  }
  requestAccess(vaultId: string, role: VaultRole, until: string, reason: string, emergency: boolean): Promise<void> {
    return this.call('RequestAccess', vaultId, role, until, reason, emergency);
  }
  getOwnRequests(): Promise<OwnAccessRequest[]> {
    return this.call('GetOwnAccessRequests');
  }
  grantRequest(vaultId: string, requestId: string, hash: string, role: VaultRole, until: string): Promise<void> {
    return this.call('GrantRequest', vaultId, requestId, hash, role, until);
  }
  denyRequest(vaultId: string, requestId: string): Promise<void> {
    return this.call('DenyRequest', vaultId, requestId);
  }
  getVaultRelease(alertId: string): Promise<VaultRelease> {
    return this.call('GetVaultRelease', alertId);
  }
  releaseVault(alertId: string): Promise<void> {
    return this.call('ReleaseVault', alertId);
  }
}
