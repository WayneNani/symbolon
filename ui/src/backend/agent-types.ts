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

import type { ExposedItem } from './sharing-types';
import type { CopyResult } from './types';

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
  vaultId: string;
  /** "expired": the record's end has passed; "revoked": the server refuses the agent, only the record is left. */
  state: 'active' | 'expired' | 'revoked';
  /** ISO time of the record's end; empty without one. */
  expiresAt: string;
  secrets: AgentSecretInfo[];
  /** The revision of the record shown. */
  revision: string;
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
  /** The item; empty for the secret of a symbolon-broker. */
  itemId: string;
  field: string;
  totp: boolean;
  /** Id (hex) of the symbolon-broker that issues it, secret is then its role; empty: an item. */
  brokerId: string;
  /** The broker issues an SSH certificate. */
  ssh: boolean;
  allow: AgentRule[];
}

/** A machine that asks this account; the name is its own claim. */
export interface WaitingMachine {
  id: string;
  name: string;
}

/** A machine that reads a vault of the account without asking, such as a symbolon-broker (spec/22 BR-1). */
export interface BrokerInfo extends BrokerVault {
  machineId: string;
  fingerprint: string;
  /** The server accepts the machine; without it a removal broke off. */
  active: boolean;
  /** The item with the broker's rules, empty without exactly one. */
  policyId: string;
  /** The broker takes the rules. */
  valid: boolean;
  /** What the rules let it issue to agents. */
  roles: BrokerRole[];
}

/** A vault with everything that a machine can read in it. */
export interface BrokerVault {
  vaultId: string;
  vault: string;
  items: ExposedItem[];
}

export interface BrokerRole {
  name: string;
  /** An SSH certificate for one of hosts; the others issue a token, for which the user names the hosts. */
  ssh: boolean;
  hosts: string[];
  /** The longest time an issued one is valid. */
  maxSeconds: number;
}

/** Something an agent may be allowed to ask for, an item or a role of a broker; never a value. */
export interface AgentChoice {
  itemId: string;
  title: string;
  /** What can be released: the name is the label or the kind, empty for the item's main value. short: only in plain mode. */
  fields: { name: string; short: boolean }[];
  /** The item can give one-time codes. */
  totp: boolean;
  /** Another account wrote the item: an agent gets it only after this account saved it in the editor (AG-9). */
  foreign: boolean;
  /** The broker of role, and what tells brokers apart (vault and start of the fingerprint); empty for an item. */
  brokerId: string;
  broker: string;
  role: BrokerRole | null;
}

export interface AgentSecretDraft {
  handle: string;
  itemId: string;
  field: string;
  totp: boolean;
  hosts: string[];
  plain: boolean;
  windowSeconds: number;
  allow: AgentRule[];
  /** A role of a broker instead of an item; both empty for an item. */
  brokerId: string;
  role: string;
}

export interface AgentDraft {
  /** The agent to change; empty registers the machine compared last. */
  agentId: string;
  /** AgentInfo.revision; "changed" if there is another one by now. */
  revision: string;
  name: string;
  vaultId: string;
  /** 0: never, -1: keeps the end of an existing agent. */
  expiresDays: number;
  secrets: AgentSecretDraft[];
}

export interface AgentBackend {
  /** Lets machines ask this account for 10 minutes and returns the command to run on the agent's, or on that of a broker. */
  openWindow(broker: boolean): Promise<string>;
  copyCommand(broker: boolean): Promise<CopyResult>;
  waiting(): Promise<WaitingMachine[]>;
  /** Checks the fingerprint read on a waiting machine; "invalid" if it is another one. save or saveBroker then registers it. */
  compare(machineId: string, fingerprint: string): Promise<void>;
  /** The items of a vault with a value for an agent, by title, then the roles of brokers. */
  choices(vaultId: string): Promise<AgentChoice[]>;
  save(draft: AgentDraft): Promise<void>;
  /** The account's agents, by name. */
  list(): Promise<AgentInfo[]>;
  /** Revokes an agent: the server refuses its machine, then its record goes to the trash. */
  revoke(id: string): Promise<void>;
  brokers(): Promise<BrokerInfo[]>;
  /** The vaults a broker can be given: for programs, of this account, never shared (spec/05 MA-6). */
  brokerVaults(): Promise<BrokerVault[]>;
  /** Lets the machine compared last read a vault without asking. */
  saveBroker(vaultId: string): Promise<void>;
  /** The server refuses the machine, then the vaults it read get a new key. */
  removeBroker(machineId: string): Promise<void>;
  /** The open requests that passed the device's checks, oldest first; empty if there is none. Polled by the UI. */
  getRequests(): Promise<AgentApproval[]>;
  /** Decides the request shown: its id and hash (spec/23 AG-10, AG-11). */
  answer(id: string, hash: string, decision: AgentDecision): Promise<void>;
}
