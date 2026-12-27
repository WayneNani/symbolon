import type { ContactCheck, ContactView, ContactsBackend } from './contacts-types';
import { BackendError, type BackendErrorCode } from './types';

/**
 * Sample contacts, the members of the sample org (fake-admin.ts): one verified, one accepted on first use, one only
 * seen. Safety numbers are examples.
 */
export function sampleContacts(now: number): ContactView[] {
  return [
    {
      accountId: 'a2',
      name: 'Mara',
      pin: 'verified',
      verified: new Date(now - 30 * 86_400_000).toISOString(),
      safetyNumber: '12345 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890',
    },
    {
      accountId: 'a3',
      name: 'Jonas',
      pin: 'tofu',
      verified: null,
      safetyNumber: '40597 58940 15249 82686 84321 88918 40987 75866 76579 56159 14037 04290',
    },
    {
      accountId: 'a4',
      name: 'Lea',
      pin: 'seen',
      verified: null,
      safetyNumber: '80785 35436 73497 15762 51468 52065 76041 63191 07360 79982 03937 98099',
    },
  ];
}

/** In-memory ContactsBackend for tests and the preview. */
export class FakeContacts implements ContactsBackend {
  /** Test hook: the next call rejects with this code. */
  fail: BackendErrorCode | null = null;

  constructor(
    private contacts: ContactView[],
    private readonly locked: () => boolean,
    private readonly now: () => number,
  ) {}

  /** What checkContact reports per account (default: current); test hook and preview. */
  checks = new Map<string, ContactCheck>();

  /** Test hook: the device no longer pins an account. */
  forget(accountId: string): void {
    this.contacts = this.contacts.filter((c) => c.accountId !== accountId);
  }

  private guard(): void {
    if (this.locked()) {
      throw new BackendError('locked');
    }
    if (this.fail !== null) {
      const code = this.fail;
      this.fail = null;
      throw new BackendError(code);
    }
  }

  listContacts(): Promise<ContactView[]> {
    return new Promise((resolve) => {
      this.guard();
      resolve(structuredClone(this.contacts));
    });
  }

  /** The contacts now, for the sample sharing. */
  peek(): ContactView[] {
    return this.contacts;
  }

  /** Only "robin" is an account that the server shows. */
  addContact(handle: string): Promise<ContactView> {
    return new Promise((resolve) => {
      this.guard();
      if (handle !== 'robin') {
        throw new BackendError('not-found');
      }
      const contact: ContactView = {
        accountId: 'a9',
        name: handle,
        pin: 'tofu',
        verified: null,
        safetyNumber: '11111 22222 33333 44444 55555 66666 77777 88888 99999 00000 12121 34343',
      };
      this.contacts = [...this.contacts, contact];
      resolve(structuredClone(contact));
    });
  }

  verifyContact(accountId: string, safetyNumber: string): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      const contact = this.contacts.find((c) => c.accountId === accountId);
      if (contact === undefined) {
        throw new BackendError('not-found');
      }
      if (safetyNumber.replace(/\s/g, '') !== contact.safetyNumber.replace(/\s/g, '')) {
        throw new BackendError('invalid');
      }
      this.contacts = this.contacts.map((c) =>
        c.accountId === accountId ? { ...c, pin: 'verified', verified: new Date(this.now()).toISOString() } : c,
      );
      resolve();
    });
  }

  private pinned(accountId: string): ContactView {
    const contact = this.contacts.find((c) => c.accountId === accountId);
    if (contact === undefined) {
      throw new BackendError('not-found');
    }
    return contact;
  }

  checkContact(accountId: string): Promise<ContactCheck> {
    return new Promise((resolve) => {
      this.guard();
      this.pinned(accountId);
      resolve(structuredClone(this.checks.get(accountId) ?? { status: 'current', servedSafetyNumber: null, fork: null }));
    });
  }

  acceptKeyChange(accountId: string, safetyNumber: string): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      this.pinned(accountId);
      const served = this.checks.get(accountId)?.servedSafetyNumber ?? null;
      if (served === null || safetyNumber.replace(/\s/g, '') !== served.replace(/\s/g, '')) {
        throw new BackendError('invalid');
      }
      const at = new Date(this.now()).toISOString();
      this.contacts = this.contacts.map((c) =>
        c.accountId === accountId ? { ...c, pin: 'verified', verified: at, safetyNumber: served } : c,
      );
      this.checks.delete(accountId);
      resolve();
    });
  }

  acceptContactResolution(accountId: string, resolution: string): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      this.pinned(accountId);
      const shown = this.checks.get(accountId)?.fork?.resolution ?? null;
      if (shown === null) {
        throw new BackendError('integrity');
      }
      if (shown.hash !== resolution) {
        throw new BackendError('invalid');
      }
      this.checks.delete(accountId);
      resolve();
    });
  }
}
