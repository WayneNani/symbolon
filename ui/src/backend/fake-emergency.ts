import type { ContactView } from './contacts-types';
import type { EmergencyBackend, EmergencyView } from './emergency-types';
import { BackendError, type AccountChoice, type BackendErrorCode } from './types';

const DAY = 86_400_000;

/** In-memory EmergencyBackend for tests and the preview. */
export class FakeEmergency implements EmergencyBackend {
  /** Test hook: what getEmergency returns; the calls change it. */
  view: EmergencyView;
  /** Test hook: the accounts of this installation (SetupState.accounts). */
  accounts: AccountChoice[] = [];
  /** Every change, for tests: the method and its arguments. */
  readonly calls: unknown[][] = [];
  private readonly failures = new Map<keyof EmergencyBackend, BackendErrorCode>();

  constructor(private readonly host: { locked: () => boolean; lock: () => void; now: () => number; contacts: () => ContactView[] }) {
    const at = (days: number) => new Date(host.now() + days * DAY).toISOString();
    const none = { hash: 'h', seen: null, releaseAt: null, shares: 0, needed: 0 };
    this.view = {
      setup: null,
      trusts: [
        { accountId: 'robin', name: 'Robin', threshold: 2, waitDays: 14 },
        { accountId: 'alex', name: 'Alex', threshold: 2, waitDays: 7 },
      ],
      requests: [
        { ...none, id: 'r1', state: 'waiting', ownerId: 'robin', owner: 'Robin', requester: 'Kim', seen: at(-1), releaseAt: at(13) },
        { ...none, id: 'r2', state: 'mine', ownerId: 'alex', owner: 'Alex', requester: 'Ich', shares: 2, needed: 2 },
      ],
      incomplete: false,
    };
  }

  /** Test hook: every call of method rejects with code until set to null. */
  setFailure(method: keyof EmergencyBackend, code: BackendErrorCode | null): void {
    if (code === null) {
      this.failures.delete(method);
      return;
    }
    this.failures.set(method, code);
  }

  private change(method: keyof EmergencyBackend, args: unknown[], fn: () => void, whenLocked = false): Promise<void> {
    return new Promise((resolve) => {
      if (this.host.locked() !== whenLocked) {
        throw new BackendError(whenLocked ? 'invalid' : 'locked');
      }
      const code = this.failures.get(method);
      if (code !== undefined) {
        throw new BackendError(code);
      }
      if (method !== 'getEmergency') {
        this.calls.push([method, ...args]);
      }
      fn();
      resolve();
    });
  }

  async getEmergency(): Promise<EmergencyView> {
    await this.change('getEmergency', [], () => undefined);
    return structuredClone(this.view);
  }

  setupEmergency(accountIds: string[], threshold: number, days: number): Promise<void> {
    return this.change('setupEmergency', [accountIds, threshold, days], () => {
      const trustees = this.host.contacts().filter((c) => accountIds.includes(c.accountId));
      this.view.setup = { trustees: trustees.map((c) => c.name), threshold, waitDays: days, ready: true };
    });
  }

  finishEmergency(): Promise<void> {
    return this.change('finishEmergency', [], () => {
      this.view.setup = this.view.setup && { ...this.view.setup, ready: true };
    });
  }

  revokeEmergency(): Promise<void> {
    return this.change('revokeEmergency', [], () => {
      this.view.setup = null;
      this.view.requests = this.view.requests.filter((r) => r.state !== 'own');
    });
  }

  requestEmergency(ownerId: string): Promise<void> {
    return this.change('requestEmergency', [ownerId], () => {
      const owner = this.view.trusts.filter((t) => t.accountId === ownerId).map((t) => t.name).join('');
      this.view.requests.push({ id: 'r9', hash: 'h', state: 'mine', ownerId, owner, requester: 'Ich', seen: null, releaseAt: null, shares: 1, needed: 2 });
    });
  }

  approveEmergency(requestId: string, hash: string): Promise<void> {
    return this.change('approveEmergency', [requestId, hash], () => {
      this.view.requests = this.view.requests.map((r) => (r.id === requestId ? { ...r, state: 'released' } : r));
    });
  }

  openEmergency(requestId: string, handle: string, tpmPin: string | null): Promise<void> {
    return this.change('openEmergency', [requestId, handle, ...(tpmPin === null ? [] : [tpmPin])], () => {
      this.accounts = [
        { id: '', handle: 'ich', current: false },
        { id: 'alex', handle, current: true },
      ];
      this.host.lock();
    });
  }

  switchAccount(accountId: string): Promise<void> {
    return this.change(
      'switchAccount',
      [accountId],
      () => {
        this.accounts = this.accounts.map((a) => ({ ...a, current: a.id === accountId }));
      },
      true,
    );
  }

  removeAccount(accountId: string): Promise<void> {
    return this.change(
      'removeAccount',
      [accountId],
      () => {
        this.accounts = [];
      },
      true,
    );
  }
}
