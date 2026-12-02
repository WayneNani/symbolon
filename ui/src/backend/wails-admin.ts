import type { AdminBackend, ApprovalResult, OrgAdminView, OrgSummary, ReleaseResult } from './types';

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
}
