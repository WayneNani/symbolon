import type { EmergencyBackend, EmergencyView } from './emergency-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** EmergencyBackend over the Wails bindings (spec/12). */
export class WailsEmergency implements EmergencyBackend {
  constructor(private readonly call: Call) {}

  getEmergency(): Promise<EmergencyView> {
    return this.call('GetEmergency');
  }
  setupEmergency(accountIds: string[], threshold: number, days: number): Promise<void> {
    return this.call('SetupEmergency', accountIds, threshold, days);
  }
  finishEmergency(): Promise<void> {
    return this.call('FinishEmergency');
  }
  revokeEmergency(): Promise<void> {
    return this.call('RevokeEmergency');
  }
  requestEmergency(ownerId: string): Promise<void> {
    return this.call('RequestEmergency', ownerId);
  }
  approveEmergency(requestId: string, hash: string): Promise<void> {
    return this.call('ApproveEmergency', requestId, hash);
  }
  openEmergency(requestId: string, handle: string, tpmPin: string | null): Promise<void> {
    return this.call('OpenEmergency', requestId, handle, tpmPin);
  }
  switchAccount(accountId: string): Promise<void> {
    return this.call('SwitchAccount', accountId);
  }
  removeAccount(accountId: string): Promise<void> {
    return this.call('RemoveAccount', accountId);
  }
}
