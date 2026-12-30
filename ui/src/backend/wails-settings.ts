import type { PairingRequestView, RemovalPlan, Settings, SettingsBackend } from './settings-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** SettingsBackend over the Wails bindings (OI-75). */
export class WailsSettings implements SettingsBackend {
  constructor(private readonly call: Call) {}

  getSettings(): Promise<Settings> {
    return this.call('GetSettings');
  }
  setSettings(settings: Settings): Promise<void> {
    return this.call('SetSettings', settings);
  }
  getRemovalPlan(deviceId: string): Promise<RemovalPlan> {
    return this.call('GetRemovalPlan', deviceId);
  }
  renameDevice(deviceId: string, name: string): Promise<void> {
    return this.call('RenameDevice', deviceId, name);
  }
  removeDevice(deviceId: string): Promise<void> {
    return this.call('RemoveDevice', deviceId);
  }
  expectPairing(): Promise<void> {
    return this.call('ExpectPairing');
  }
  receivePairing(code: string): Promise<PairingRequestView> {
    return this.call('ReceivePairing', code);
  }
  approvePairing(authorityId: string): Promise<void> {
    return this.call('ApprovePairing', authorityId);
  }
  declinePairing(): Promise<void> {
    return this.call('DeclinePairing');
  }
}
