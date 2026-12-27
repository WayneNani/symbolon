import type { ContactCheck, ContactView, ContactsBackend } from './contacts-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** ContactsBackend over the Wails bindings (OI-8). */
export class WailsContacts implements ContactsBackend {
  constructor(private readonly call: Call) {}

  listContacts(): Promise<ContactView[]> {
    return this.call('ListContacts');
  }
  addContact(handle: string): Promise<ContactView> {
    return this.call('AddContact', handle);
  }
  verifyContact(accountId: string, safetyNumber: string): Promise<void> {
    return this.call('VerifyContact', accountId, safetyNumber);
  }
  checkContact(accountId: string): Promise<ContactCheck> {
    return this.call('CheckContact', accountId);
  }
  acceptKeyChange(accountId: string, safetyNumber: string): Promise<void> {
    return this.call('AcceptKeyChange', accountId, safetyNumber);
  }
  acceptContactResolution(accountId: string, resolution: string): Promise<void> {
    return this.call('AcceptContactResolution', accountId, resolution);
  }
}
