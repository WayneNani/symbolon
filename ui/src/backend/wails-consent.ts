import type { ConsentBackend, WaitingVaults } from './consent-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** ConsentBackend over the Wails bindings (OI-327). */
export class WailsConsent implements ConsentBackend {
  constructor(private readonly call: Call) {}

  getWaitingVaults(after: string): Promise<WaitingVaults> {
    return this.call('GetWaitingVaults', after);
  }
  acceptVaultOwner(vaultId: string, name: string): Promise<void> {
    return this.call('AcceptVaultOwner', vaultId, name);
  }
  declineVault(vaultId: string): Promise<void> {
    return this.call('DeclineVault', vaultId);
  }
}
