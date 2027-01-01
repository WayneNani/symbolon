import type {
  CreatedLink,
  LinksBackend,
  RequestInboxView,
  RequestLinkDraft,
  RequestLinkView,
  ShareLinkDraft,
  ShareLinkView,
} from './links-types';
import { BackendError, type BackendErrorCode } from './types';

type LinksMethod = keyof LinksBackend;

/** A stored submission of the fake: its view and the concealed values. */
interface FakeSubmission {
  view: RequestInboxView['submissions'][number];
  secrets: Map<number, string>;
}

interface FakeRequest {
  link: RequestLinkView;
  submissions: FakeSubmission[];
}

/**
 * In-memory LinksBackend for tests and the preview (no cryptography, never real data). A sample request with two
 * submissions (one replayed by the "server", one damaged) and a share link.
 */
export class FakeLinks implements LinksBackend {
  private readonly requests: FakeRequest[];
  private readonly shares: ShareLinkView[];
  private readonly failures = new Map<LinksMethod, BackendErrorCode>();
  private sequence = 0;
  /** Every link the fake "copied" (the real backend writes the clipboard; the UI never sees a link). */
  readonly copied: string[] = [];
  /** Test hooks: whether the device can write the inbox's target vault, and the vault's name there. */
  inboxWritable = true;
  inboxVaultName: string | null = 'Persönlich';
  /** Every accepted submission, as [requestId, seq, title]. */
  readonly accepted: [string, number, string | null][] = [];

  constructor(
    private readonly locked: () => boolean,
    private readonly now: () => number = Date.now,
    private readonly vaultName: (vaultId: string) => string | null = () => 'Persönlich',
  ) {
    const at = (minutes: number) => new Date(this.now() + minutes * 60_000).toISOString();
    this.requests = [
      {
        link: {
          id: 'r1',
          state: 'used',
          purpose: 'Zugang zum Kundenserver web-01',
          vaultId: 'personal',
          vaultName: 'Persönlich',
          createdAt: at(-120),
          expiresAt: at(2 * 1440),
          maxSubmissions: 3,
          submissions: 3,
          pending: 3,
          failed: 1,
          email: true,
          codesSent: 2,
          codeFailures: 5,
        },
        submissions: [
          {
            view: {
              seq: 1,
              receivedAt: at(-30),
              duplicateOf: null,
              damaged: false,
              fields: [
                { name: 'Benutzer', concealed: false, value: 'admin\\u202e' },
                { name: 'Passwort', concealed: true, value: null },
              ],
            },
            secrets: new Map([[1, 'Kiefer-Regal-Fluss-42']]),
          },
          {
            view: { seq: 2, receivedAt: at(-29), duplicateOf: 1, damaged: false, fields: [] },
            secrets: new Map(),
          },
          {
            view: { seq: 3, receivedAt: at(-10), duplicateOf: null, damaged: true, fields: [] },
            secrets: new Map(),
          },
        ],
      },
      {
        link: {
          id: 'r2',
          state: 'active',
          purpose: null,
          vaultId: null,
          vaultName: null,
          createdAt: at(-1440),
          expiresAt: at(1440),
          maxSubmissions: 1,
          submissions: 0,
          pending: 0,
          failed: 0,
          email: false,
          codesSent: 0,
          codeFailures: 0,
        },
        submissions: [],
      },
    ];
    this.shares = [
      {
        id: 's1',
        state: 'active',
        createdAt: at(-60),
        expiresAt: at(6 * 1440),
        maxViews: 2,
        views: 1,
        lastViewAt: at(-5),
        failed: 0,
        email: true,
        codesSent: 1,
        codeFailures: 0,
      },
      {
        id: 's2',
        state: 'consumed',
        createdAt: at(-3000),
        expiresAt: at(1440),
        maxViews: 1,
        views: 1,
        lastViewAt: null,
        failed: 2,
        email: false,
        codesSent: 0,
        codeFailures: 0,
      },
    ];
  }

  /** Test hook: no request and no share links. */
  clear(): void {
    this.requests.length = 0;
    this.shares.length = 0;
  }

  /** Test hook: the next call of method rejects with code. */
  failNext(method: LinksMethod, code: BackendErrorCode): void {
    this.failures.set(method, code);
  }

  private guard(method: LinksMethod): BackendError | null {
    if (this.locked()) {
      return new BackendError('locked');
    }
    const code = this.failures.get(method);
    if (code === undefined) {
      return null;
    }
    this.failures.delete(method);
    return new BackendError(code);
  }

  private run<T>(method: LinksMethod, fn: () => T): Promise<T> {
    const failure = this.guard(method);
    if (failure !== null) {
      return Promise.reject(failure);
    }
    return new Promise((resolve) => {
      resolve(fn()); // a BackendError thrown by fn rejects the promise
    });
  }

  private request(id: string): FakeRequest {
    const r = this.requests.find((x) => x.link.id === id);
    if (r === undefined) {
      throw new BackendError('not-found');
    }
    return r;
  }

  private submission(requestId: string, seq: number): { request: FakeRequest; index: number } {
    const request = this.request(requestId);
    const index = request.submissions.findIndex((s) => s.view.seq === seq);
    if (index < 0) {
      throw new BackendError('not-found');
    }
    return { request, index };
  }

  private created(expiresHours: number, link: string): CreatedLink {
    this.copied.push(link);
    return { id: link, expiresAt: new Date(this.now() + expiresHours * 3_600_000).toISOString(), clearsAfterSeconds: 30 };
  }

  private drop(request: FakeRequest, index: number): void {
    request.submissions.splice(index, 1);
    request.link.pending = request.submissions.length;
  }

  listRequestLinks(): Promise<RequestLinkView[]> {
    return this.run('listRequestLinks', () => this.requests.map((r) => ({ ...r.link })));
  }

  createRequestLink(draft: RequestLinkDraft): Promise<CreatedLink> {
    return this.run('createRequestLink', () => {
      if (draft.purpose.trim() === '') {
        throw new BackendError('invalid');
      }
      this.sequence++;
      const id = `new-${String(this.sequence)}`;
      this.requests.unshift({
        link: {
          id,
          state: 'active',
          purpose: draft.purpose.trim(),
          vaultId: draft.vaultId,
          vaultName: this.vaultName(draft.vaultId),
          createdAt: new Date(this.now()).toISOString(),
          expiresAt: new Date(this.now() + draft.expiresHours * 3_600_000).toISOString(),
          maxSubmissions: draft.maxSubmissions,
          submissions: 0,
          pending: 0,
          failed: 0,
          email: draft.email !== null,
          codesSent: 0,
          codeFailures: 0,
        },
        submissions: [],
      });
      return this.created(draft.expiresHours, id);
    });
  }

  revokeRequestLink(id: string): Promise<void> {
    return this.run('revokeRequestLink', () => {
      this.request(id).link.state = 'revoked';
    });
  }

  getRequestInbox(): Promise<RequestInboxView[]> {
    return this.run('getRequestInbox', () =>
      this.requests
        .filter((r) => r.submissions.length > 0 && r.link.purpose !== null)
        .map((r) => ({
          requestId: r.link.id,
          purpose: r.link.purpose ?? '',
          vaultId: r.link.vaultId ?? '',
          vaultName: this.inboxVaultName,
          writable: this.inboxWritable,
          submissions: r.submissions.map((s) => ({ ...s.view })),
        })),
    );
  }

  revealSubmissionValue(requestId: string, seq: number, index: number): Promise<string> {
    return this.run('revealSubmissionValue', () => {
      const { request, index: at } = this.submission(requestId, seq);
      const s = request.submissions[at] as FakeSubmission;
      if (s.view.damaged) {
        throw new BackendError('integrity');
      }
      const value = s.secrets.get(index) ?? s.view.fields[index]?.value;
      if (value === undefined || value === null) {
        throw new BackendError('not-found');
      }
      return value;
    });
  }

  acceptSubmission(requestId: string, seq: number, title: string | null): Promise<string> {
    return this.run('acceptSubmission', () => {
      const { request, index } = this.submission(requestId, seq);
      if ((request.submissions[index] as FakeSubmission).view.damaged) {
        throw new BackendError('integrity');
      }
      this.accepted.push([requestId, seq, title]);
      this.drop(request, index);
      return `accepted-${String(seq)}`;
    });
  }

  discardSubmission(requestId: string, seq: number): Promise<void> {
    return this.run('discardSubmission', () => {
      const { request, index } = this.submission(requestId, seq);
      this.drop(request, index);
    });
  }

  listShareLinks(): Promise<ShareLinkView[]> {
    return this.run('listShareLinks', () => this.shares.map((s) => ({ ...s })));
  }

  createShareLink(itemId: string, draft: ShareLinkDraft): Promise<CreatedLink> {
    return this.run('createShareLink', () => {
      if (draft.fieldIds.length === 0 && !draft.urls && !draft.notes) {
        throw new BackendError('invalid');
      }
      this.sequence++;
      const id = `share-${itemId}-${String(this.sequence)}`;
      this.shares.unshift({
        id,
        state: 'active',
        createdAt: new Date(this.now()).toISOString(),
        expiresAt: new Date(this.now() + draft.expiresHours * 3_600_000).toISOString(),
        maxViews: draft.maxViews,
        views: 0,
        lastViewAt: null,
        failed: 0,
        email: draft.email !== null,
        codesSent: 0,
        codeFailures: 0,
      });
      return this.created(draft.expiresHours, id);
    });
  }

  revokeShareLink(id: string): Promise<void> {
    return this.run('revokeShareLink', () => {
      const s = this.shares.find((x) => x.id === id);
      if (s === undefined) {
        throw new BackendError('not-found');
      }
      s.state = 'revoked';
    });
  }
}
