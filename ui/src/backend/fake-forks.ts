import type { AccountForkView, ForksBackend, LogForkView, ReuploadResult } from './forks-types';
import { BackendError, type ApprovalResult, type BackendErrorCode } from './types';

/** In-memory ForksBackend for tests and the preview: a decision settles its alert. */
export class FakeForks implements ForksBackend {
  /** Test hook: the next call rejects with this code. */
  fail: BackendErrorCode | null = null;
  /** Test hooks: what the calls return. */
  account: AccountForkView;
  log: LogForkView;
  reuploaded: ReuploadResult = { uploaded: 8, failed: [], problem: null };
  approval: ApprovalResult = { appended: true, approvals: 1, threshold: 1 };
  /** Every decision, for tests: the method and its arguments. */
  readonly calls: unknown[][] = [];

  constructor(
    private readonly locked: () => boolean,
    /** Takes an alert out of the notification area. */
    private readonly settle: (alertId: string) => void,
    now: number,
  ) {
    const at = (days: number) => new Date(now - days * 86_400_000).toISOString();
    this.account = {
      since: at(5),
      own: [{ seq: 12, type: 'remove-authority', subject: 'Altes Handy (d7730b4e)', kind: 'device', signers: 'Laptop (5c20e9f1)', at: at(4) }],
      served: [{ seq: 12, type: 'add-authority', subject: 'Tablet (09ab6e35)', kind: 'device', signers: 'Altes Handy (d7730b4e)', at: at(3) }],
      resolved: false,
      resolvable: true,
      signers: [{ id: 'laptop', name: 'Laptop (5c20e9f1)', kind: 'device' }],
    };
    this.log = {
      kind: 'vault',
      name: 'Projekt Web',
      ownHead: '9 (3f6a1c02)',
      servedHead: '9 (b81d44e7)',
      own: [{ seq: 9, type: 'revoke', subject: 'Robin', signers: 'dir', at: at(4) }],
      served: { seq: 9, type: 'grant', subject: 'Alex', signers: 'Kim', at: at(3) },
      lost: [{ kind: 'role', name: 'Robin', detail: '' }],
      carried: [{ kind: 'role', name: 'Robin', detail: '' }],
      readmitted: [30, 31, 33].map((seq) => ({ seq, account: 'Robin' })),
      forged: [],
      suspect: [],
      incomplete: false,
      resolved: false,
      resolvedBy: '',
      resolvable: true,
      threshold: 1,
    };
  }

  private run<T>(fn: () => T): Promise<T> {
    return new Promise((resolve) => {
      if (this.locked()) {
        throw new BackendError('locked');
      }
      const code = this.fail;
      this.fail = null;
      if (code !== null) {
        throw new BackendError(code);
      }
      resolve(fn());
    });
  }

  private decide<T>(alertId: string, call: unknown[], result: T, settled = true): Promise<T> {
    return this.run(() => {
      this.calls.push(call);
      if (settled) {
        this.settle(alertId);
      }
      return result;
    });
  }

  getAccountFork(): Promise<AccountForkView> {
    return this.run(() => structuredClone(this.account));
  }
  acceptAccountFork(): Promise<void> {
    return this.decide('account-fork', ['acceptAccountFork'], undefined);
  }
  resolveAccountFork(code: string, remove: string[]): Promise<void> {
    return this.decide('account-fork', ['resolveAccountFork', code, remove], undefined);
  }
  reupload(): Promise<ReuploadResult> {
    return this.decide('server-behind', ['reupload'], this.reuploaded, this.reuploaded.problem === null);
  }
  getLogFork(): Promise<LogForkView> {
    return this.run(() => structuredClone(this.log));
  }
  acceptLogFork(alertId: string): Promise<void> {
    return this.decide(alertId, ['acceptLogFork', alertId], undefined);
  }
  resolveLogFork(alertId: string): Promise<ApprovalResult> {
    return this.decide(alertId, ['resolveLogFork', alertId], this.approval, this.approval.appended);
  }
}
