/**
 * Approval per use for AI agents (spec/23 §5, AP 4.6): part of the VaultBackend contract as `VaultBackend.agents`.
 * Hosts without it (the extension) leave it out and show no agent dialogs.
 *
 * Rules for implementations (in addition to types.ts):
 * - Only requests that passed the device's checks (spec/23 AG-9) are returned; the UI never sees a refused one.
 * - agent, secret, field, destination, mode and windowSeconds are authenticated (agent record and the agent's
 *   signature). purpose is the agent's own claim: the UI shows it quoted and marked as unverified.
 * - Values never reach the UI: the backend releases them itself after "approve".
 */

/** How the value is used: injected by symbolon-proxy, or handed to the agent process (plain). */
export type AgentMode = 'proxy' | 'plain';

/** The answer to a request. */
export type AgentDecision = 'approve' | 'deny';

/** An allow rule of a secret (spec/23 AG-16): the methods and the path pattern a request must match. */
export interface AgentRule {
  methods: string[];
  path: string;
}

/** An open agent request this device checked. */
export interface AgentApproval {
  id: string;
  /**
   * request_hash of exactly the request shown. The answer passes it back: the backend decides only that request
   * (spec/23 AG-10), since the server could list another request under the same id.
   */
  hash: string;
  /**
   * Confirmation code of the request (spec/23 AG-27), computed by the backend from the request it checked, never
   * taken from the server: the agent side shows the same code for the same request ("K7F3-QX9M").
   */
  confirm: string;
  /** The agent's name from its record. */
  agent: string;
  /** Fingerprint of the agent identity the record pins (spec/23 AG-10), as compared at registration. */
  agentFingerprint: string;
  /** Title of the item whose value is released (with a broker: the broker role). */
  secret: string;
  /** Field label or kind; empty: the item's value. */
  field: string;
  handle: string;
  /** Host the value goes to (enforced by the proxy, advisory in plain mode). */
  destination: string;
  mode: AgentMode;
  windowSeconds: number;
  /** Allow rules of the secret (enforced by the proxy, advisory in plain mode); empty: every request. */
  allow: AgentRule[];
  /**
   * Id (hex) of the symbolon-broker that mints a short-lived token for the secret (spec/23 AG-17); secret is then the
   * broker role. Empty: the value of an item.
   */
  broker: string;
  /**
   * SHA256 fingerprint of the SSH key the broker certifies for the destination (spec/23 AG-20); secret is then the
   * broker role. Empty: a token or a value.
   */
  sshKey: string;
  /**
   * A one-time code of the item's TOTP configuration (spec/23 AG-23): the device computes the code, the TOTP key stays
   * on the device, and the window ends at the latest with the code's period (windowSeconds is the most it can be).
   */
  totp: boolean;
  /** Stated by the agent, unverified; may be empty. */
  purpose: string;
  /** ISO time of the request (the agent's clock). */
  requestedAt: string;
}

/** An agent of the account (spec/23 AG-5). */
export interface AgentInfo {
  /** Item id of the agent's record. */
  id: string;
  name: string;
  fingerprint: string;
  /** Name of the vault with the record. */
  vault: string;
  /** "expired": the record's end has passed; "revoked": the server refuses the agent, only the record is left. */
  state: 'active' | 'expired' | 'revoked';
  /** ISO time of the record's end; empty without one. */
  expiresAt: string;
  secrets: AgentSecretInfo[];
}

/** A secret an agent may ask for. */
export interface AgentSecretInfo {
  handle: string;
  /** Title of the item or the broker role; empty if the item is gone. */
  secret: string;
  destination: string;
  /** The agent process may get the value itself. */
  plain: boolean;
  windowSeconds: number;
}

export interface AgentBackend {
  /** The account's agents, by name. */
  list(): Promise<AgentInfo[]>;
  /** Revokes an agent: the server refuses its machine, then its record goes to the trash. */
  revoke(id: string): Promise<void>;
  /** The open requests that passed the device's checks, oldest first; empty if there is none. Polled by the UI. */
  getRequests(): Promise<AgentApproval[]>;
  /** Decides the request shown: its id and hash (spec/23 AG-10, AG-11). */
  answer(id: string, hash: string, decision: AgentDecision): Promise<void>;
}
