import type { ContactView } from './contacts-types';
import type { DirectorySource, DirectorySuggestion, OffboardPreview, OffboardResult, OrgJoined, VaultGrant } from './family-types';
import {
  BackendError,
  type AdminBackend,
  type ApprovalResult,
  type BackendErrorCode,
  type CopyResult,
  type OrgAdminView,
  type OrgMemberView,
  type OrgRole,
  type OrgSummary,
  type PolicySetting,
  type ReleaseResult,
  type WaitingEntryView,
} from './types';

type AdminMethod = keyof AdminBackend;

const DEFAULT_POLICY: Readonly<Record<string, string | null>> = {
  share_links: 'allow',
  share_link_max_days: '30',
  share_link_max_views: '100',
  min_client: '1',
  device_storage: 'any',
  ssh_confirm: 'false',
  breach_check: 'true',
  export: 'true',
  admin_access: 'false',
  icons: 'allow',
  'idp.issuer': null,
  'idp.client_id': null,
  'idp.max_age': null,
  'idp.group': null,
  optional: 'icons',
};

type PolicyValues = Readonly<Record<string, string | null>>;

/** The settings of a policy change from one policy to another, given as differences to the default policy. */
export function policyChange(from: PolicyValues, to: PolicyValues): PolicySetting[] {
  const before = { ...DEFAULT_POLICY, ...from };
  const after = { ...DEFAULT_POLICY, ...to };
  return [...new Set([...Object.keys(before), ...Object.keys(after)])].map((key) => {
    const old = before[key] ?? null;
    const now = after[key] ?? null;
    return { key, known: key in DEFAULT_POLICY, old, new: now, changed: old !== now };
  });
}

const policy = (values: PolicyValues): PolicySetting[] => policyChange(values, values);

const TEAM_POLICY: PolicyValues = { share_links: 'password', share_link_max_days: '7', export: 'false', admin_access: 'true' };

/** A member whose devices and codes do not matter. */
const NEWCOMER: OrgMemberView = {
  accountId: '',
  name: '',
  role: 'member',
  pin: 'verified',
  hardwareDevices: 1,
  softwareDevices: 0,
  passkeys: 0,
  recoveryCodes: 8,
  emergencyAccess: 0,
};

/** The number an applicant of the sample orgs reads out. */
export const APPLICANT_NUMBER = '11111 22222 33333 44444 55555 66666 77777 88888 99999 00000 12345 67890';

/** Sample orgs of the preview: a team at threshold 2 with open proposals, the family, and a club the account only belongs to. */
export function sampleOrgs(now: number): OrgAdminView[] {
  const inDays = (days: number) => new Date(now + days * 86_400_000).toISOString();
  return [
    {
      org: { id: 'team', name: 'Team Infrastruktur', myRole: 'owner' },
      policy: {
        threshold: 2,
        admins: 3,
        settings: policy(TEAM_POLICY),
        supported: true,
        unknownKeys: [],
      },
      members: [
        { accountId: 'a1', name: 'Ich', role: 'owner', pin: 'me', hardwareDevices: 2, softwareDevices: 1, passkeys: 1, recoveryCodes: 8, emergencyAccess: 0 },
        { accountId: 'a2', name: 'Mara', role: 'admin', pin: 'verified', hardwareDevices: 1, softwareDevices: 0, passkeys: 2, recoveryCodes: 8, emergencyAccess: 1 },
        { accountId: 'a3', name: 'Jonas', role: 'admin', pin: 'tofu', hardwareDevices: 0, softwareDevices: 1, passkeys: 0, recoveryCodes: 6, emergencyAccess: 0 },
        { accountId: 'a4', name: 'Lea', role: 'member', pin: 'seen', hardwareDevices: 1, softwareDevices: 1, passkeys: 0, recoveryCodes: 8, emergencyAccess: 0 },
      ],
      groups: [
        { groupId: 'g1', name: 'Betrieb', members: ['a1', 'a2'], managers: ['a4'] },
        { groupId: 'g2', name: 'Probezeit', members: [], managers: [] },
      ],
      invitations: [
        { id: 'i1', state: 'waiting', account: 'Tom', accountId: 'a5' },
        { id: 'i2', state: 'open', account: null, accountId: null },
      ],
      proposals: [
        {
          id: 'p1',
          status: 'open',
          change: { kind: 'set-role', member: 'Lea', accountId: 'a4', oldRole: 'member', role: 'admin' },
          approvers: ['Mara'],
          threshold: 2,
          forged: 0,
          expiresAt: inDays(6),
          approvedByMe: false,
        },
        {
          id: 'p2',
          status: 'open',
          change: {
            kind: 'set-policy',
            settings: policyChange(TEAM_POLICY, {
              ...TEAM_POLICY,
              share_links: 'forbid',
              admin_access: 'false',
              icons: 'forbid',
              'idp.issuer': 'https://idp.example.org/',
              'idp.client_id': 'symbolon',
              'idp.max_age': '43200',
              'idp.group': '""',
              require_backup: '{"days":7}',
            }),
          },
          approvers: ['Ich'],
          threshold: 2,
          forged: 1,
          expiresAt: inDays(3),
          approvedByMe: true,
        },
        {
          id: 'p3',
          status: 'stale',
          change: { kind: 'set-threshold', oldThreshold: 2, threshold: 3 },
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
          change: { kind: 'remove-member', member: 'Jonas', accountId: 'a3', oldRole: 'admin' },
          approvers: ['Mara'],
          threshold: 2,
          forged: 0,
          expiresAt: inDays(-1),
          approvedByMe: false,
        },
        {
          id: 'p6',
          status: 'open',
          change: { kind: 'add-member', member: 'Tom', accountId: 'a5', role: 'admin', key: '5f1c', keyState: 'differs' },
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
        {
          id: 'p8',
          status: 'open',
          change: { kind: 'resolve-fork', seq: 12, hash: 'c0ffee' },
          approvers: ['Mara'],
          threshold: 2,
          forged: 0,
          expiresAt: inDays(5),
          approvedByMe: false,
        },
      ],
      waiting: [],
      left: [],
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
      policy: { threshold: 1, admins: 1, settings: policy({ require_idp: 'true' }), supported: false, unknownKeys: ['require_idp'] },
      members: [
        { accountId: 'a1', name: 'Ich', role: 'owner', pin: 'me', hardwareDevices: 1, softwareDevices: 0, passkeys: 1, recoveryCodes: 8, emergencyAccess: 0 },
      ],
      groups: [],
      invitations: [],
      proposals: [],
      waiting: [],
      left: [],
      access: [],
    },
    {
      org: { id: 'club', name: 'Sportverein', myRole: 'member' },
      policy: { threshold: 1, admins: 1, settings: policy({}), supported: true, unknownKeys: [] },
      members: [
        { ...NEWCOMER, accountId: 'a1', name: 'Ich', pin: 'me' },
        { ...NEWCOMER, accountId: 'a2', name: 'Mara', role: 'owner' },
        { ...NEWCOMER, accountId: 'a4', name: 'Lea', pin: 'tofu' },
      ],
      groups: [
        { groupId: 'g3', name: 'Vorstand', members: ['a2', 'a4'], managers: ['a1'] },
        { groupId: 'g4', name: 'Jugend', members: ['a4'], managers: [] },
      ],
      invitations: [],
      proposals: [],
      waiting: [],
      left: [],
      access: [],
    },
  ];
}

function known<T>(found: T | undefined): T {
  if (found === undefined) {
    throw new BackendError('not-found');
  }
  return found;
}

/**
 * In-memory AdminBackend for tests and the preview: approving adds the own approval and applies the change's status
 * once the threshold is reached (the proposal leaves the list); withdrawing removes it. No cryptography.
 */
export class FakeAdmin implements AdminBackend {
  /** Every withdrawal, for tests: whether it was also cancelled in the log (QR-7). */
  readonly withdrawn: { proposalId: string; cancel: boolean }[] = [];
  /** Every other change, for tests: the method and its arguments. */
  readonly calls: unknown[][] = [];
  /** Test hook: who applies, as meetApplicant shows them. */
  applicant: ContactView = { accountId: 'a5', name: 'Tom', pin: 'seen', verified: null, safetyNumber: APPLICANT_NUMBER };
  private readonly failures = new Map<AdminMethod, BackendErrorCode>();
  private draft: PolicySetting[] = [];
  private counter = 0;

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

  /** Test hook: an org to change in place. */
  edit(orgId: string): OrgAdminView {
    return this.org(orgId);
  }

  listOrgs(): Promise<OrgSummary[]> {
    return this.call('listOrgs', () => [...this.orgs.map((o) => structuredClone(o.org)), ...this.pending]);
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
      if (p.change === null || p.change.kind === 'other') {
        throw new BackendError('not-found'); // not shown in full (QU-4)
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

  createOrg(name: string): Promise<string> {
    return this.call('createOrg', () => {
      this.checkName(name);
      const id = this.newId('org');
      this.orgs.push({
        org: { id, name, myRole: 'owner' },
        policy: { threshold: 1, admins: 1, settings: policy({}), supported: true, unknownKeys: [] },
        members: [{ ...NEWCOMER, accountId: 'a1', name: 'Ich', role: 'owner', pin: 'me' }],
        groups: [],
        invitations: [],
        proposals: [],
        waiting: [],
        left: [],
        access: [],
      });
      return id;
    });
  }

  joinOrg(invitation: string, name: string): Promise<OrgJoined> {
    return this.call('joinOrg', () => {
      if (!invitation.startsWith('symbolon-org:')) {
        throw new BackendError('invalid');
      }
      this.checkName(name);
      const org: OrgSummary = { id: this.newId('org'), name, myRole: 'waiting' };
      this.pending.push(org);
      return { orgId: org.id, name, owner: { ...this.applicant, accountId: 'a2', name: 'Mara' } };
    });
  }

  invite(orgId: string): Promise<string> {
    return this.call('invite', () => {
      const id = this.newId('i');
      this.org(orgId).invitations.push({ id, state: 'open', account: null, accountId: null });
      return `symbolon-org:7Q2MK3XW${id.toUpperCase()}`;
    });
  }

  copyInvitation(invitation: string): Promise<CopyResult> {
    return this.call('copyInvitation', () => {
      this.calls.push(['copyInvitation', invitation]);
      return { clearsAfterSeconds: 30 };
    });
  }

  meetApplicant(orgId: string, accountId: string): Promise<ContactView> {
    return this.call('meetApplicant', () => {
      this.applicantOf(orgId, accountId);
      return { ...this.applicant };
    });
  }

  admit(orgId: string, accountId: string, name: string, safetyNumber: string): Promise<void> {
    return this.call('admit', () => {
      const org = this.org(orgId);
      const i = this.applicantOf(orgId, accountId);
      if (this.applicant.pin !== 'verified' && safetyNumber !== this.applicant.safetyNumber) {
        throw new BackendError('invalid');
      }
      org.invitations = org.invitations.filter((x) => x !== i);
      org.members.push({ ...NEWCOMER, accountId, name });
    });
  }

  setRole(orgId: string, accountId: string, role: OrgRole): Promise<ApprovalResult> {
    return this.change('setRole', orgId, [accountId, role], (org) => {
      known(org.members.find((m) => m.accountId === accountId)).role = role;
    });
  }

  removeMember(orgId: string, accountId: string): Promise<ApprovalResult> {
    return this.change('removeMember', orgId, [accountId], (org) => {
      org.members = org.members.filter((m) => m.accountId !== accountId);
    });
  }

  /** Test hook: what previewOffboard shows. */
  preview: OffboardPreview = {
    vaults: [
      { name: 'Infrastruktur', kept: false, admins: ['Ich', 'Mara'], error: null },
      { name: 'Buchhaltung', kept: true, admins: ['Mara'], error: null },
    ],
    changes: [],
    unknown: false,
  };

  previewOffboard(): Promise<OffboardPreview> {
    return this.call('previewOffboard', () => structuredClone(this.preview));
  }

  async offboard(orgId: string, accountId: string): Promise<OffboardResult> {
    const approval = await this.change('offboard', orgId, [accountId], (org) => {
      const [member] = org.members.filter((m) => m.accountId === accountId);
      org.members = org.members.filter((m) => m !== member);
      org.left.push(...(member === undefined ? [] : [{ accountId, name: member.name }]));
    });
    const items = this.preview.vaults.some((v) => !v.kept)
      ? [{ vault: 'Infrastruktur', title: 'Router', type: 'login' as const, keyType: '', fingerprint: '', line: '' }]
      : [];
    return { approval, vaults: structuredClone(this.preview.vaults), items };
  }

  setGroup(orgId: string, groupId: string, name: string, members: string[], managers: string[]): Promise<void> {
    return this.call('setGroup', () => {
      const { groups } = this.org(orgId);
      const at = groups.findIndex((g) => g.groupId === groupId);
      if (at < 0) {
        if (groups.some((g) => g.name === name)) {
          throw new BackendError('name-taken');
        }
        groups.push({ groupId: this.newId('g'), name, members, managers });
      } else {
        groups[at] = { groupId, name, members, managers };
      }
    });
  }

  previewPolicy(orgId: string, values: Record<string, string>): Promise<PolicySetting[]> {
    return this.call('previewPolicy', () => {
      this.calls.push(['previewPolicy', orgId, values]);
      const now = Object.fromEntries(this.org(orgId).policy.settings.map((s) => [s.key, s.new]));
      const { idp, ...rest } = values;
      const [issuer = null, client = null, age = null, group = null] = idp === undefined || idp === 'none' ? [] : idp.split(',');
      const login = idp === undefined ? {} : { 'idp.issuer': issuer, 'idp.client_id': client, 'idp.max_age': age, 'idp.group': group === '' ? '""' : group };
      this.draft = policyChange(now, { ...now, ...rest, ...login });
      return structuredClone(this.draft);
    });
  }

  proposePolicy(orgId: string): Promise<ApprovalResult> {
    return this.change('proposePolicy', orgId, [], (org) => {
      org.policy.settings = this.draft.map((s) => ({ ...s, old: s.new, changed: false }));
    });
  }

  setThreshold(orgId: string, threshold: number): Promise<ApprovalResult> {
    return this.change('setThreshold', orgId, [threshold], (org) => {
      org.policy.threshold = threshold;
    });
  }

  /** Test hook: who grantVaultAdmins gives access. */
  grants: VaultGrant[] = [{ vault: 'Infrastruktur', account: 'Jonas' }];

  grantVaultAdmins(): Promise<VaultGrant[]> {
    return this.call('grantVaultAdmins', () => this.grants.splice(0));
  }

  compareDirectory(orgId: string, source: DirectorySource): Promise<DirectorySuggestion[]> {
    return this.call('compareDirectory', () => {
      this.calls.push(['compareDirectory', orgId, source]);
      return [
        { kind: 'no-account', name: 'nora', accountId: '' },
        { kind: 'invite', name: 'paul', accountId: 'a7' },
        { kind: 'admit', name: 'tom', accountId: 'a5' },
        { kind: 'offboard', name: 'Lea', accountId: 'a4' },
      ];
    });
  }

  resetIdP(orgId: string, accountId: string): Promise<void> {
    return this.call('resetIdP', () => {
      this.calls.push(['resetIdP', orgId, accountId]);
    });
  }

  /** Orgs that have not admitted the account. */
  private readonly pending: OrgSummary[] = [];

  /** A change that counts at once with one signature, and else waits for the others. */
  private change(method: AdminMethod, orgId: string, args: unknown[], apply: (org: OrgAdminView) => void): Promise<ApprovalResult> {
    return this.call(method, () => {
      const org = this.org(orgId);
      const { threshold } = org.policy;
      this.calls.push([method, orgId, ...args]);
      if (threshold === 1) {
        apply(org);
      }
      return { appended: threshold === 1, approvals: 1, threshold };
    });
  }

  private newId(kind: string): string {
    this.counter += 1;
    return `${kind}-${String(this.counter)}`;
  }

  private checkName(name: string): void {
    if (/[/@]/.test(name) || [...this.orgs.map((o) => o.org), ...this.pending].some((o) => o.name === name)) {
      throw new BackendError('name-taken');
    }
  }

  private applicantOf(orgId: string, accountId: string) {
    return known(this.org(orgId).invitations.find((i) => i.state === 'waiting' && i.accountId === accountId));
  }

  private org(orgId: string): OrgAdminView {
    return known(this.orgs.find((o) => o.org.id === orgId));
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
