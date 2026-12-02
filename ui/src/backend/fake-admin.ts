import {
  BackendError,
  type AdminBackend,
  type ApprovalResult,
  type BackendErrorCode,
  type OrgAdminView,
  type OrgSummary,
  type PolicySettings,
  type ReleaseResult,
  type WaitingEntryView,
} from './types';

type AdminMethod = keyof AdminBackend;

const DEFAULT_POLICY: PolicySettings = {
  shareLinks: 'allow',
  shareLinkMaxDays: 30,
  shareLinkMaxViews: 100,
  minClient: 1,
  deviceStorage: 'any',
  sshConfirm: false,
  breachCheck: true,
  export: true,
  adminAccess: false,
};

/** Sample orgs of the preview: a team at threshold 2 with open proposals, and the family. */
export function sampleOrgs(now: number): OrgAdminView[] {
  const inDays = (days: number) => new Date(now + days * 86_400_000).toISOString();
  return [
    {
      org: { id: 'team', name: 'Team Infrastruktur', myRole: 'owner' },
      policy: {
        threshold: 2,
        admins: 3,
        settings: { ...DEFAULT_POLICY, shareLinks: 'password', shareLinkMaxDays: 7, export: false, adminAccess: true },
        supported: true,
        unknownKeys: [],
      },
      members: [
        { accountId: 'a1', name: 'Ich', role: 'owner', pin: 'me', hardwareDevices: 2, softwareDevices: 1, passkeys: 1, recoveryCodes: 8 },
        { accountId: 'a2', name: 'Mara', role: 'admin', pin: 'verified', hardwareDevices: 1, softwareDevices: 0, passkeys: 2, recoveryCodes: 8 },
        { accountId: 'a3', name: 'Jonas', role: 'admin', pin: 'tofu', hardwareDevices: 0, softwareDevices: 1, passkeys: 0, recoveryCodes: 6 },
        { accountId: 'a4', name: 'Lea', role: 'member', pin: 'seen', hardwareDevices: 1, softwareDevices: 1, passkeys: 0, recoveryCodes: 8 },
      ],
      invitations: [
        { id: 'i1', state: 'waiting', account: 'Tom' },
        { id: 'i2', state: 'open', account: null },
        { id: 'i3', state: 'admitted', account: 'Lea' },
      ],
      proposals: [
        {
          id: 'p1',
          status: 'open',
          change: { kind: 'set-role', member: 'Lea', role: 'admin' },
          approvers: ['Mara'],
          threshold: 2,
          forged: 0,
          expiresAt: inDays(6),
          approvedByMe: false,
        },
        {
          id: 'p2',
          status: 'open',
          change: { kind: 'set-policy', settings: { ...DEFAULT_POLICY, shareLinks: 'forbid' } },
          approvers: ['Ich'],
          threshold: 2,
          forged: 1,
          expiresAt: inDays(3),
          approvedByMe: true,
        },
        {
          id: 'p3',
          status: 'stale',
          change: { kind: 'set-threshold', threshold: 3 },
          approvers: [],
          threshold: 2,
          forged: 0,
          expiresAt: inDays(1),
          approvedByMe: false,
        },
        {
          id: 'p4',
          status: 'invalid',
          change: null,
          approvers: [],
          threshold: 2,
          forged: 0,
          expiresAt: null,
          approvedByMe: false,
        },
        {
          id: 'p5',
          status: 'expired',
          change: { kind: 'remove-member', member: 'Jonas' },
          approvers: ['Mara'],
          threshold: 2,
          forged: 0,
          expiresAt: inDays(-1),
          approvedByMe: false,
        },
        {
          id: 'p6',
          status: 'open',
          change: { kind: 'add-member', member: 'Tom', role: 'admin' },
          approvers: [],
          threshold: 2,
          forged: 0,
          expiresAt: inDays(5),
          approvedByMe: false,
        },
        {
          id: 'p7',
          status: 'open',
          change: { kind: 'other', type: 'set-ca' },
          approvers: [],
          threshold: 2,
          forged: 0,
          expiresAt: inDays(5),
          approvedByMe: false,
        },
      ],
      waiting: [],
      access: [
        {
          vaultId: 'infra',
          vaultName: 'Infrastruktur',
          principals: [
            { name: 'Ich', role: 'admin', orgMember: true },
            { name: 'Mara', role: 'admin', orgMember: true },
            { name: 'Lea', role: 'write', orgMember: true },
            { name: 'Kai', role: 'read', orgMember: false },
          ],
        },
      ],
    },
    {
      org: { id: 'family', name: 'Familie', myRole: 'owner' },
      policy: { threshold: 1, admins: 1, settings: DEFAULT_POLICY, supported: false, unknownKeys: ['require_idp'] },
      members: [
        { accountId: 'a1', name: 'Ich', role: 'owner', pin: 'me', hardwareDevices: 1, softwareDevices: 0, passkeys: 1, recoveryCodes: 8 },
      ],
      invitations: [],
      proposals: [],
      waiting: [],
      access: [],
    },
  ];
}

/**
 * In-memory AdminBackend for tests and the preview: approving adds the own approval and applies the change's status
 * once the threshold is reached (the proposal leaves the list); withdrawing removes it. No cryptography.
 */
export class FakeAdmin implements AdminBackend {
  /** Every withdrawal, for tests: whether it was also cancelled in the log (QR-7). */
  readonly withdrawn: { proposalId: string; cancel: boolean }[] = [];
  private readonly failures = new Map<AdminMethod, BackendErrorCode>();

  constructor(
    private readonly orgs: OrgAdminView[],
    private readonly locked: () => boolean,
  ) {}

  /** Test hook: every call of method rejects with code until set to null. */
  setFailure(method: AdminMethod, code: BackendErrorCode | null): void {
    if (code === null) {
      this.failures.delete(method);
      return;
    }
    this.failures.set(method, code);
  }

  listOrgs(): Promise<OrgSummary[]> {
    return this.call('listOrgs', () => this.orgs.map((o) => structuredClone(o.org)));
  }

  getOrgAdmin(orgId: string): Promise<OrgAdminView> {
    return this.call('getOrgAdmin', () => structuredClone(this.org(orgId)));
  }

  approveProposal(orgId: string, proposalId: string): Promise<ApprovalResult> {
    return this.call('approveProposal', () => {
      const org = this.org(orgId);
      const p = org.proposals.find((x) => x.id === proposalId);
      if (p?.status !== 'open') {
        throw new BackendError(p === undefined ? 'not-found' : 'invalid');
      }
      if (!p.approvedByMe) {
        p.approvedByMe = true;
        p.approvers.push('Ich');
      }
      const appended = p.approvers.length >= p.threshold;
      if (appended) {
        org.proposals = org.proposals.filter((x) => x !== p);
      }
      return { appended, approvals: p.approvers.length, threshold: p.threshold };
    });
  }

  withdrawProposal(orgId: string, proposalId: string, cancel: boolean): Promise<void> {
    return this.call('withdrawProposal', () => {
      const org = this.org(orgId);
      this.withdrawn.push({ proposalId, cancel });
      org.proposals = org.proposals.filter((x) => x.id !== proposalId);
    });
  }

  /** Test hook: the org log waits for these entries (AN-4). */
  setWaiting(orgId: string, waiting: WaitingEntryView[]): void {
    const org = this.org(orgId);
    org.waiting = waiting;
    org.proposals = [];
    org.invitations = [];
  }

  releaseOrg(orgId: string): Promise<ReleaseResult> {
    return this.call('releaseOrg', () => {
      const org = this.org(orgId);
      if (org.waiting.length === 0) {
        throw new BackendError('not-found');
      }
      const released = [...new Set(org.waiting.map((w) => w.account))];
      org.waiting = [];
      return { released, stillWaiting: false };
    });
  }

  private org(orgId: string): OrgAdminView {
    const org = this.orgs.find((o) => o.org.id === orgId);
    if (org === undefined) {
      throw new BackendError('not-found');
    }
    return org;
  }

  private call<T>(method: AdminMethod, run: () => T): Promise<T> {
    return new Promise<T>((resolve) => {
      const failure = this.failures.get(method);
      if (failure !== undefined) {
        throw new BackendError(failure);
      }
      if (this.locked()) {
        throw new BackendError('locked');
      }
      resolve(run());
    });
  }
}
