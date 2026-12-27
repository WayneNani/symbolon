/**
 * Running a family or a team (spec/05 §8, 13, 24 §6): founding and joining an org, its members, groups and rules, and
 * members who leave. Part of AdminBackend. A change that needs more than one signature becomes a proposal (ApprovalResult).
 */
import type { ContactView } from './contacts-types';
import type { ExposedItem, RemovalPreview } from './sharing-types';
import type { ApprovalResult, CopyResult, OrgRole, PolicySetting } from './types';

/** An org after its invitation was redeemed; an admin still has to admit the account. */
export interface OrgJoined {
  orgId: string;
  name: string;
  /** Whose safety number to compare; null for an org this device knows from an earlier membership. */
  owner: ContactView | null;
}

/** A group of an org; members and managers are account ids. */
export interface OrgGroupView {
  groupId: string;
  name: string;
  members: string[];
  /** Who may change the members beside the owners and admins (spec/03 OL-3). */
  managers: string[];
}

/** An org vault a leaving member holds; kept: one of admins has to remove the member there. */
export interface OffboardVault {
  name: string;
  kept: boolean;
  admins: string[];
  /** The code of a removal that failed; offboarding again continues with it (spec/13 OB-2). */
  error: string | null;
}

export interface OffboardPreview extends RemovalPreview {
  vaults: OffboardVault[];
}

export interface OffboardResult {
  /** null for an account that was no member any more. */
  approval: ApprovalResult | null;
  vaults: OffboardVault[];
  items: (ExposedItem & { vault: string })[];
}

/** An account that got a vault. */
export interface VaultGrant {
  vault: string;
  account: string;
}

/** A pasted list with one user name per line, or without one the group of a SCIM service. The token is not kept. */
export interface DirectorySource {
  names: string;
  url: string;
  group: string;
  token: string;
}

/** A difference between the directory and the members (spec/24 DS-1); accountId is empty for "no-account". */
export interface DirectorySuggestion {
  kind: 'no-account' | 'invite' | 'admit' | 'offboard';
  name: string;
  accountId: string;
}

export interface FamilyBackend {
  /** Returns the org's id; rejects "name-taken" for a name that is taken or not allowed. */
  createOrg(name: string): Promise<string>;
  /** Redeems an invitation; "invalid" if it is none, "not-found" if it was used or is over. name is the local name. */
  joinOrg(invitation: string, name: string): Promise<OrgJoined>;
  /** Creates an invitation, which is valid once and for 7 days. */
  invite(orgId: string): Promise<string>;
  copyInvitation(invitation: string): Promise<CopyResult>;
  /** Pins an account that redeemed an invitation, so that its safety number can be compared (spec/02 PN-1). */
  meetApplicant(orgId: string, accountId: string): Promise<ContactView>;
  /** Admits an applicant; "invalid" if the number differs. The number is empty for a verified contact. */
  admit(orgId: string, accountId: string, name: string, safetyNumber: string): Promise<void>;
  setRole(orgId: string, accountId: string, role: OrgRole): Promise<ApprovalResult>;
  removeMember(orgId: string, accountId: string): Promise<ApprovalResult>;
  previewOffboard(orgId: string, accountId: string): Promise<OffboardPreview>;
  /** Removes a member from the org and from every org vault the account administers (spec/13 OB-1). */
  offboard(orgId: string, accountId: string): Promise<OffboardResult>;
  /** groupId is empty for a new group; name is used for a group without a local name. */
  setGroup(orgId: string, groupId: string, name: string, members: string[], managers: string[]): Promise<void>;
  /** What the values change; proposePolicy then signs exactly that. */
  previewPolicy(orgId: string, values: Record<string, string>): Promise<PolicySetting[]>;
  proposePolicy(orgId: string): Promise<ApprovalResult>;
  setThreshold(orgId: string, threshold: number): Promise<ApprovalResult>;
  /** Gives the owners and admins every org vault the account administers if the policy says so (spec/13 PO-7). */
  grantVaultAdmins(orgId: string): Promise<VaultGrant[]>;
  /** Compares the members with a directory; nothing is changed. */
  compareDirectory(orgId: string, source: DirectorySource): Promise<DirectorySuggestion[]>;
  /** Lets a member log in with another account of the IdP (spec/24 IP-12). */
  resetIdP(orgId: string, accountId: string): Promise<void>;
}
