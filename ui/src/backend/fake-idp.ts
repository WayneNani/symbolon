import type { IdPBackend, IdPLoginResult, IdPOrgView } from './idp-types';
import { BackendError, type BackendErrorCode } from './types';

const HOUR = 3_600_000;

/** In-memory IdPBackend for tests and the preview: one org with a policy and no login yet. */
export class FakeIdP implements IdPBackend {
  /** Test hook: the next call rejects with this code. */
  fail: BackendErrorCode | null = null;
  /** Test hook: the login waits until finish() or cancelIdPLogin(). */
  hold = false;
  /** Test hook: the result of the next login. */
  result: Partial<IdPLoginResult> = {};
  private orgs: IdPOrgView[];
  private waiting: { resolve: (r: IdPLoginResult) => void; reject: (e: BackendError) => void; orgId: string } | null = null;

  constructor(
    private readonly locked: () => boolean,
    private readonly now: () => number,
    orgs: IdPOrgView[] = [{ orgId: 'org-1', name: 'Firma', issuer: 'https://login.example.org', validUntil: null, valid: false }],
  ) {
    this.orgs = orgs;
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

  listIdPOrgs(): Promise<IdPOrgView[]> {
    return new Promise((resolve) => {
      this.guard();
      resolve(structuredClone(this.orgs));
    });
  }

  idpLogin(orgId: string): Promise<IdPLoginResult> {
    return new Promise((resolve, reject) => {
      this.guard();
      if (!this.orgs.some((o) => o.orgId === orgId)) {
        throw new BackendError('not-found');
      }
      if (this.waiting !== null) {
        throw new BackendError('invalid');
      }
      this.waiting = { resolve, reject, orgId };
      if (!this.hold) {
        this.finish();
      }
    });
  }

  /** Test hook: the user logged in at the IdP. */
  finish(): void {
    const w = this.waiting;
    if (w === null) {
      return;
    }
    this.waiting = null;
    const validUntil = new Date(this.now() + 12 * HOUR).toISOString();
    this.orgs = this.orgs.map((o) => (o.orgId === w.orgId ? { ...o, validUntil, valid: true } : o));
    w.resolve({ validUntil, enforced: true, subjectChanged: false, ...this.result });
  }

  cancelIdPLogin(): Promise<void> {
    return new Promise((resolve) => {
      this.guard();
      const w = this.waiting;
      this.waiting = null;
      w?.reject(new BackendError('cancelled'));
      resolve();
    });
  }
}
