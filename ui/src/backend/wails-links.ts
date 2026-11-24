import type {
  CreatedLink,
  LinksBackend,
  RequestInboxView,
  RequestLinkDraft,
  RequestLinkView,
  ShareLinkDraft,
  ShareLinkView,
} from './links-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** LinksBackend over the Wails bindings (OI-170, OI-75): each method calls the Go method of vaultapp.Bindings. */
export class WailsLinks implements LinksBackend {
  constructor(private readonly call: Call) {}

  listRequestLinks(): Promise<RequestLinkView[]> {
    return this.call('ListRequestLinks');
  }
  createRequestLink(draft: RequestLinkDraft): Promise<CreatedLink> {
    return this.call('CreateRequestLink', draft);
  }
  revokeRequestLink(id: string): Promise<void> {
    return this.call('RevokeRequestLink', id);
  }
  getRequestInbox(): Promise<RequestInboxView[]> {
    return this.call('GetRequestInbox');
  }
  revealSubmissionValue(requestId: string, seq: number, index: number): Promise<string> {
    return this.call('RevealSubmissionValue', requestId, seq, index);
  }
  acceptSubmission(requestId: string, seq: number, title: string | null): Promise<string> {
    return this.call('AcceptSubmission', requestId, seq, title);
  }
  discardSubmission(requestId: string, seq: number): Promise<void> {
    return this.call('DiscardSubmission', requestId, seq);
  }
  listShareLinks(): Promise<ShareLinkView[]> {
    return this.call('ListShareLinks');
  }
  createShareLink(itemId: string, draft: ShareLinkDraft): Promise<CreatedLink> {
    return this.call('CreateShareLink', itemId, draft);
  }
  revokeShareLink(id: string): Promise<void> {
    return this.call('RevokeShareLink', id);
  }
}
