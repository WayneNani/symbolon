import type { ContactView } from './contacts-types';
import type { DirectorySource, DirectorySuggestion, OffboardPreview, OffboardResult, OrgJoined, VaultGrant } from './family-types';
import type { AdminBackend, ApprovalResult, CopyResult, OrgAdminView, OrgRole, OrgSummary, PolicySetting, ReleaseResult } from './types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** AdminBackend over the Wails bindings (OI-111): each method calls the Go method of vaultapp.Bindings. */
export class WailsAdmin implements AdminBackend {
  constructor(private readonly call: Call) {}

  listOrgs(): Promise<OrgSummary[]> {
    return this.call('ListOrgs');
  }
  getOrgAdmin(orgId: string): Promise<OrgAdminView> {
    return this.call('GetOrgAdmin', orgId);
  }
  approveProposal(orgId: string, proposalId: string): Promise<ApprovalResult> {
    return this.call('ApproveProposal', orgId, proposalId);
  }
  withdrawProposal(orgId: string, proposalId: string, cancel: boolean): Promise<void> {
    return this.call('WithdrawProposal', orgId, proposalId, cancel);
  }
  releaseOrg(orgId: string): Promise<ReleaseResult> {
    return this.call('ReleaseOrg', orgId);
  }
  createOrg(name: string): Promise<string> {
    return this.call('CreateOrg', name);
  }
  joinOrg(invitation: string, name: string): Promise<OrgJoined> {
    return this.call('JoinOrg', invitation, name);
  }
  invite(orgId: string): Promise<string> {
    return this.call('InviteMember', orgId);
  }
  copyInvitation(invitation: string): Promise<CopyResult> {
    return this.call('CopyInvitation', invitation);
  }
  meetApplicant(orgId: string, accountId: string): Promise<ContactView> {
    return this.call('MeetApplicant', orgId, accountId);
  }
  admit(orgId: string, accountId: string, name: string, safetyNumber: string): Promise<void> {
    return this.call('AdmitMember', orgId, accountId, name, safetyNumber);
  }
  setRole(orgId: string, accountId: string, role: OrgRole): Promise<ApprovalResult> {
    return this.call('SetMemberRole', orgId, accountId, role);
  }
  removeMember(orgId: string, accountId: string): Promise<ApprovalResult> {
    return this.call('RemoveMember', orgId, accountId);
  }
  previewOffboard(orgId: string, accountId: string): Promise<OffboardPreview> {
    return this.call('PreviewOffboard', orgId, accountId);
  }
  offboard(orgId: string, accountId: string): Promise<OffboardResult> {
    return this.call('OffboardMember', orgId, accountId);
  }
  setGroup(orgId: string, groupId: string, name: string, members: string[], managers: string[]): Promise<void> {
    return this.call('SetOrgGroup', orgId, groupId, name, members, managers);
  }
  previewPolicy(orgId: string, values: Record<string, string>): Promise<PolicySetting[]> {
    return this.call('PreviewOrgPolicy', orgId, values);
  }
  proposePolicy(orgId: string): Promise<ApprovalResult> {
    return this.call('ProposeOrgPolicy', orgId);
  }
  setThreshold(orgId: string, threshold: number): Promise<ApprovalResult> {
    return this.call('SetOrgThreshold', orgId, threshold);
  }
  grantVaultAdmins(orgId: string): Promise<VaultGrant[]> {
    return this.call('GrantVaultAdmins', orgId);
  }
  compareDirectory(orgId: string, source: DirectorySource): Promise<DirectorySuggestion[]> {
    return this.call('CompareDirectory', orgId, source);
  }
  resetIdP(orgId: string, accountId: string): Promise<void> {
    return this.call('ResetIdPAccount', orgId, accountId);
  }
}
