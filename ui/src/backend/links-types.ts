/**
 * Request links and share links of the desktop app (spec/18, spec/08; OI-170, OI-75). Optional on VaultBackend:
 * hosts without them (the extension) show no link screens.
 *
 * Rules for implementations:
 * - The link of a new request or share carries its key: it never reaches the UI. Creating one copies it to the
 *   clipboard in the backend (cleared like a copied value) and resolves with its id, expiry and clearing time.
 * - Submissions are not authenticated (spec/18 RL-3). Every string of a submission is display data: the UI renders it
 *   as text; the backend has made control and bidirectional formatting characters visible. Concealed values are null
 *   and leave the backend only through `revealSubmissionValue`, one at a time, on an explicit user action.
 * - Accepting imports a submission into the request's target vault (a new login) and deletes it at the server;
 *   discarding deletes it without importing. Both ask first in the UI.
 */

/** States the server reports; anything else is "unknown". */
export type RequestLinkState = 'active' | 'used' | 'expired' | 'revoked' | 'locked' | 'unknown';
export type ShareLinkState = 'active' | 'consumed' | 'expired' | 'revoked' | 'locked' | 'unknown';

/** Email confirmation of a link (spec/18 §10); the address itself is stored nowhere readable. */
export interface LinkMail {
  email: boolean;
  codesSent: number;
  codeFailures: number;
}

export interface RequestLinkView extends LinkMail {
  id: string;
  state: RequestLinkState;
  /** From the requester's state; null when the state does not open. */
  purpose: string | null;
  vaultId: string | null;
  /** null when this device does not read the target vault. */
  vaultName: string | null;
  createdAt: string;
  expiresAt: string;
  maxSubmissions: number;
  submissions: number;
  pending: number;
  failed: number;
}

export interface SubmissionField {
  name: string;
  concealed: boolean;
  /** null for concealed fields. */
  value: string | null;
}

export interface SubmissionView {
  seq: number;
  receivedAt: string;
  /** An earlier submission with the same encapsulated key: the server replayed it (spec/18 §6). */
  duplicateOf: number | null;
  /** The submission does not open; it can only be discarded. */
  damaged: boolean;
  fields: SubmissionField[];
}

export interface RequestInboxView {
  requestId: string;
  purpose: string;
  vaultId: string;
  vaultName: string | null;
  /** False when this device cannot write the target vault: accepting is not offered. */
  writable: boolean;
  submissions: SubmissionView[];
}

export interface RequestFieldDraft {
  name: string;
  concealed: boolean;
}

export interface RequestLinkDraft {
  purpose: string;
  fields: RequestFieldDraft[];
  vaultId: string;
  /** 1 … 720 hours. */
  expiresHours: number;
  /** 1 … 10. */
  maxSubmissions: number;
  /** Optional password the submitter needs as well; sent on another channel. */
  password: string | null;
  /** Optional address the submitter confirms with a mailed code: "mail-address" refuses it, "no-mail" the server. */
  email: string | null;
}

export interface CreatedLink {
  id: string;
  expiresAt: string;
  /** The link was copied; the clipboard is cleared after this many seconds. */
  clearsAfterSeconds: number;
}

export interface ShareLinkView extends LinkMail {
  id: string;
  state: ShareLinkState;
  createdAt: string;
  expiresAt: string;
  maxViews: number;
  views: number;
  lastViewAt: string | null;
  failed: number;
}

/** What a share link of an item carries: fields by the ids of the shown item, URLs and notes; never TOTP or passkey. */
export interface ShareLinkDraft {
  fieldIds: string[];
  urls: boolean;
  notes: boolean;
  /** null: the item's title. */
  title: string | null;
  /** 1 … 720 hours. */
  expiresHours: number;
  /** 1 … 100. */
  maxViews: number;
  password: string | null;
  /** As in RequestLinkDraft. */
  email: string | null;
  /** A private SSH key is shared only when the user confirmed it. */
  allowPrivateKey: boolean;
}

export interface LinksBackend {
  listRequestLinks(): Promise<RequestLinkView[]>;
  createRequestLink(draft: RequestLinkDraft): Promise<CreatedLink>;
  revokeRequestLink(id: string): Promise<void>;
  getRequestInbox(): Promise<RequestInboxView[]>;
  revealSubmissionValue(requestId: string, seq: number, index: number): Promise<string>;
  /** Imports a submission as a new item and resolves with its id; title null takes the purpose. */
  acceptSubmission(requestId: string, seq: number, title: string | null): Promise<string>;
  discardSubmission(requestId: string, seq: number): Promise<void>;
  listShareLinks(): Promise<ShareLinkView[]>;
  createShareLink(itemId: string, draft: ShareLinkDraft): Promise<CreatedLink>;
  revokeShareLink(id: string): Promise<void>;
}
