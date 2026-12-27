import type { SecurityKeyBackend, SecurityKeyStatus } from './securitykey-types';
import type { KeyPasskeys } from './types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** SecurityKeyBackend over the Wails bindings (spec/07 KS-9). */
export class WailsSecurityKey implements SecurityKeyBackend {
  constructor(private readonly call: Call) {}

  getSecurityKey(): Promise<SecurityKeyStatus> {
    return this.call('GetSecurityKey');
  }
  unlockWithSecurityKey(pin: string): Promise<void> {
    return this.call('UnlockWithSecurityKey', pin);
  }
  enrollSecurityKey(pin: string): Promise<void> {
    return this.call('EnrollSecurityKey', pin);
  }
  removeSecurityKey(id: string): Promise<void> {
    return this.call('RemoveSecurityKey', id);
  }
  removeKeyStoreCopy(pin: string): Promise<void> {
    return this.call('RemoveKeyStoreCopy', pin);
  }
  registerKeyAuthority(pin: string, name: string): Promise<void> {
    return this.call('RegisterKeyAuthority', pin, name);
  }
  declineKeyAuthority(id: string): Promise<void> {
    return this.call('DeclineKeyAuthority', id);
  }
  readKeyPasskeys(pin: string, name: string): Promise<KeyPasskeys> {
    return this.call('ReadKeyPasskeys', pin, name);
  }
  setKeyPasskey(itemId: string, name: string, present: boolean): Promise<void> {
    return this.call('SetKeyPasskey', itemId, name, present);
  }
}
