import type { SecurityKeyBackend, SecurityKeyStatus } from './securitykey-types';
import type { KeyPasskeys } from './types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;
type EventsOn = (name: string, callback: (...data: unknown[]) => void) => () => void;

/** The event the Go side emits when a security key waits for a touch (desktop/runtime.go). */
export const TOUCH_EVENT = 'symbolon:touch';

/** SecurityKeyBackend over the Wails bindings (spec/07 KS-9). */
export class WailsSecurityKey implements SecurityKeyBackend {
  constructor(
    private readonly call: Call,
    private readonly events: EventsOn,
  ) {}

  onTouch(listener: (number: number) => void): () => void {
    return this.events(TOUCH_EVENT, (number) => {
      listener(Number(number));
    });
  }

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
  renameSecurityKey(id: string, name: string): Promise<void> {
    return this.call('RenameSecurityKey', id, name);
  }
  removeKeyStoreCopy(pin: string): Promise<void> {
    return this.call('RemoveKeyStoreCopy', pin);
  }
  registerKeyAuthority(pin: string, name: string, keys: readonly string[], anyway: boolean): Promise<void> {
    return this.call('RegisterKeyAuthority', pin, name, keys, anyway);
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
