import type { AccountForkView, ForksBackend, LogForkView, ReuploadResult } from './forks-types';
import type { ApprovalResult } from './types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** ForksBackend over the Wails bindings (spec/03 FR-4…FR-8, spec/28 W-B). */
export class WailsForks implements ForksBackend {
  constructor(private readonly call: Call) {}

  getAccountFork(): Promise<AccountForkView> {
    return this.call('GetAccountFork');
  }
  acceptAccountFork(): Promise<void> {
    return this.call('AcceptAccountFork');
  }
  resolveAccountFork(code: string, remove: string[]): Promise<void> {
    return this.call('ResolveAccountFork', code, remove);
  }
  reupload(): Promise<ReuploadResult> {
    return this.call('Reupload');
  }
  getLogFork(alertId: string): Promise<LogForkView> {
    return this.call('GetLogFork', alertId);
  }
  acceptLogFork(alertId: string): Promise<void> {
    return this.call('AcceptLogFork', alertId);
  }
  resolveLogFork(alertId: string): Promise<ApprovalResult> {
    return this.call('ResolveLogFork', alertId);
  }
}
