import type {
  AccountBackend,
  AccountHistory,
  AccountInfo,
  DeletionResult,
  AccountRequest,
  ConfirmRequestView,
  KeySetup,
  RecoveryCheck,
  RecoveryCodesResult,
  RecoveryRequest,
  RecoverySheet,
} from './account-types';
import type { PairingCode, PairingRequest } from './types';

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
  getAccount(): Promise<AccountInfo> {
    return this.call('GetAccount');
  }
  deleteAccount(handle: string): Promise<DeletionResult> {
    return this.call('DeleteAccount', handle);
  }
  startAccount(request: AccountRequest): Promise<RecoverySheet> {
    return this.call('StartAccount', request);
  }
  confirmAccount(code: string): Promise<RecoveryCodesResult> {
    return this.call('ConfirmAccount', code);
  }
  beginKeySetup(request: AccountRequest, deviceOnly: boolean): Promise<KeySetup> {
    return this.call('BeginKeySetup', request, deviceOnly);
  }
  enrollSetupKey(pin: string): Promise<KeySetup> {
    return this.call('EnrollSetupKey', pin);
  }
  nameSetupKey(id: string, name: string): Promise<KeySetup> {
    return this.call('NameSetupKey', id, name);
  }
  removeSetupKey(id: string): Promise<KeySetup> {
    return this.call('RemoveSetupKey', id);
  }
  finishKeySetup(): Promise<RecoverySheet> {
    return this.call('FinishKeySetup');
  }
  beginKeyPairing(request: PairingRequest, deviceOnly: boolean): Promise<KeySetup> {
    return this.call('BeginKeyPairing', request, deviceOnly);
  }
  startKeyPairing(): Promise<PairingCode> {
    return this.call('StartKeyPairing');
  }
  startRecovery(request: RecoveryRequest): Promise<RecoveryCheck> {
    return this.call('StartRecovery', request);
  }
  recoverWithKeys(deviceOnly: boolean): Promise<KeySetup> {
    return this.call('RecoverWithKeys', deviceOnly);
  }
  finishRecovery(code: string, tpmPin?: string): Promise<void> {
    return this.call('FinishRecovery', code, tpmPin ?? null);
  }
  beginKeySignIn(request: RecoveryRequest, deviceOnly: boolean): Promise<KeySetup> {
    return this.call('BeginKeySignIn', request, deviceOnly);
  }
  finishKeySignIn(pin: string): Promise<void> {
    return this.call('FinishKeySignIn', pin);
  }
  cancelSetup(): Promise<void> {
    return this.call('CancelSetup');
  }
  startNewState(): Promise<void> {
    return this.call('StartNewState');
  }
  startConfirmation(): Promise<{ code: string }> {
    return this.call('StartConfirmation');
  }
  awaitConfirmation(): Promise<void> {
    return this.call('AwaitConfirmation');
  }
  cancelConfirmation(): Promise<void> {
    return this.call('CancelConfirmation');
  }
  getAccountHistory(): Promise<AccountHistory> {
    return this.call('GetAccountHistory');
  }
  confirmByHistory(head: string, own: AccountHistory['own']): Promise<void> {
    return this.call('ConfirmByHistory', head, own);
  }
  getConfirmationRequest(code: string): Promise<ConfirmRequestView> {
    return this.call('GetConfirmationRequest', code);
  }
  approveConfirmation(code: string, deviceId: string): Promise<void> {
    return this.call('ApproveConfirmation', code, deviceId);
  }
}
