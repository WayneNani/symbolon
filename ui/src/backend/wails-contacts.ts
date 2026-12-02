import type { ContactView, ContactsBackend } from './contacts-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** ContactsBackend over the Wails bindings (OI-8). */
export class WailsContacts implements ContactsBackend {
  constructor(private readonly call: Call) {}

  listContacts(): Promise<ContactView[]> {
    return this.call('ListContacts');
  }
  verifyContact(accountId: string, safetyNumber: string): Promise<void> {
    return this.call('VerifyContact', accountId, safetyNumber);
  }
}
