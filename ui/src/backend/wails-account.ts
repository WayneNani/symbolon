import type { AccountBackend, RecoveryCodesResult, RecoverySheet } from './account-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** AccountBackend over the Wails bindings (OI-75). */
export class WailsAccount implements AccountBackend {
  constructor(private readonly call: Call) {}

  newRecoveryCodes(): Promise<RecoverySheet> {
    return this.call('NewRecoveryCodes');
  }
  confirmRecoveryCodes(code: string): Promise<RecoveryCodesResult> {
    return this.call('ConfirmRecoveryCodes', code);
  }
  discardRecoveryCodes(): Promise<void> {
    return this.call('DiscardRecoveryCodes');
  }
}
