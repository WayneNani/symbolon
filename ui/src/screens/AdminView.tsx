import { useCallback, useState, type ReactNode } from 'react';
import type {
  AdminBackend,
  InvitationView,
  OrgAdminView,
  OrgMemberView,
  OrgSummary,
  PolicySettings,
  ProposalChange,
  ProposalView,
  VaultAccessView,
} from '../backend/types';
import { BackendError } from '../backend/types';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
import { ErrorState, LoadingState } from '../components/common';
import { useFailure, useToast } from '../components/toast';
import { Badge, type Tone } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { useBackend } from '../backend/context';
import type { ContactView } from '../backend/contacts-types';
import { VerifyContactDialog } from './ContactsView';
import { useAsync } from '../lib/useAsync';
import { useNow } from '../lib/useNow';

const statusTone: Record<ProposalView['status'], Tone> = { open: 'accent', stale: 'neutral', expired: 'neutral', invalid: 'bad' };

/**
 * Administration of an org (spec/13 §4): quorum and policy, proposals with approve and withdraw, members with their
 * devices, invitations and the access matrix. Everything is computed by the backend from validated logs; the UI only
 * shows it and asks before signing.
 */
export function AdminView({ admin }: { admin: AdminBackend }) {
  const { t } = useI18n();
  const loadOrgs = useCallback(() => admin.listOrgs(), [admin]);
  const { state, reload } = useAsync(loadOrgs);
  return (
    <section aria-labelledby="admin-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <h2 id="admin-heading" className="m-0 text-xl font-semibold">
        {t('admin.title')}
      </h2>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && <Orgs admin={admin} orgs={state.data} />}
    </section>
  );
}

function Orgs({ admin, orgs }: { admin: AdminBackend; orgs: OrgSummary[] }) {
  const { t } = useI18n();
  const [selected, setSelected] = useState(orgs[0]?.id);
  if (selected === undefined) {
    return <p className="m-0 text-sm text-muted">{t('admin.none')}</p>;
  }
  return (
    <>
      {orgs.length > 1 && (
        <label className="flex items-center gap-2 text-sm">
          {t('admin.org')}
          <select
            value={selected}
            onChange={(event) => {
              setSelected(event.target.value);
            }}
            className="rounded-md border border-line bg-panel px-2 py-1 text-ink"
          >
            {orgs.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </select>
        </label>
      )}
      <Org key={selected} admin={admin} orgId={selected} />
    </>
  );
}

function Org({ admin, orgId }: { admin: AdminBackend; orgId: string }) {
  const load = useCallback(() => admin.getOrgAdmin(orgId), [admin, orgId]);
  const { state, reload } = useAsync(load);
  if (state.status === 'loading') {
    return <LoadingState />;
  }
  if (state.status === 'error') {
    return <ErrorState code={state.code} onRetry={reload} />;
  }
  return <OrgDetails admin={admin} view={state.data} onChanged={reload} />;
}

function OrgDetails({ admin, view, onChanged }: { admin: AdminBackend; view: OrgAdminView; onChanged: () => void }) {
  const { t } = useI18n();
  const contacts = useBackend().contacts;
  const fail = useFailure();
  const [checking, setChecking] = useState<ContactView | null>(null);
  // A member that is not verified can be checked like a contact (spec/13 AV-7a).
  const check =
    contacts === undefined
      ? undefined
      : (accountId: string) => {
          contacts.listContacts().then((list) => {
            const found = list.find((c) => c.accountId === accountId);
            if (found === undefined) {
              throw new BackendError('not-found');
            }
            setChecking(found);
          }).catch(fail);
        };
  return (
    <>
      {view.waiting.length > 0 && <Waiting admin={admin} view={view} onChanged={onChanged} />}
      <PolicyCard view={view} />
      <Card title={t('admin.proposals')}>
        <Proposals admin={admin} orgId={view.org.id} proposals={view.proposals} onChanged={onChanged} />
      </Card>
      <Card title={t('admin.members')}>
        <ul className="m-0 list-none p-0">
          {view.members.map((m) => (
            <Member key={m.accountId} member={m} onCheck={check} />
          ))}
        </ul>
      </Card>
      {contacts !== undefined && (
        <VerifyContactDialog
          contacts={contacts}
          contact={checking}
          onClose={() => {
            setChecking(null);
          }}
          onVerified={onChanged}
        />
      )}
      <Card title={t('admin.invitations')}>
        {view.invitations.length === 0 ? (
          <p className="m-0 text-sm text-muted">{t('admin.invitations.empty')}</p>
        ) : (
          <ul className="m-0 list-none p-0">
            {view.invitations.map((i) => (
              <Invitation key={i.id} invitation={i} />
            ))}
          </ul>
        )}
      </Card>
      <Card title={t('admin.access')}>
        <Access access={view.access} />
      </Card>
    </>
  );
}

/**
 * A stuck org log (spec/03 AN-4): the entries it waits for and the release, after the CLI's question (`symbolon org
 * release`). The backend signs only on the position this view showed.
 */
function Waiting({ admin, view, onChanged }: { admin: AdminBackend; view: OrgAdminView; onChanged: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [confirm, setConfirm] = useState<ConfirmRequest | null>(null);
  const names = [...new Set(view.waiting.map((w) => w.account))].join(', ');
  const release = () => {
    setConfirm({
      title: t('admin.release.title', { names }),
      body: t('admin.release.body', { names }),
      confirm: t('admin.release'),
      onConfirm: () => {
        setConfirm(null);
        admin.releaseOrg(view.org.id).then((r) => {
          notify(t(r.stillWaiting ? 'admin.release.pending' : 'admin.release.done', { names: r.released.join(', ') }));
          onChanged();
        }, (error: unknown) => {
          fail(error);
          onChanged();
        });
      },
    });
  };
  return (
    <section aria-labelledby="waiting-heading" className="rounded-xl bg-warn-soft px-4 py-3.5 text-warn">
      <h3 id="waiting-heading" className="m-0 mb-1 text-sm font-semibold">
        {t('admin.waiting')}
      </h3>
      <p className="m-0 mb-2 text-sm">{t('admin.waiting.hint')}</p>
      <ul className="m-0 mb-2 list-none p-0 text-sm">
        {view.waiting.map((w) => (
          <li key={w.seq}>{t('admin.waiting.entry', { seq: w.seq, type: w.type, account: w.account })}</li>
        ))}
      </ul>
      <Button size="sm" onClick={release}>
        {t('admin.release')}
      </Button>
      <ConfirmDialog
        request={confirm}
        onCancel={() => {
          setConfirm(null);
        }}
      />
    </section>
  );
}

function PolicyCard({ view }: { view: OrgAdminView }) {
  const { t } = useI18n();
  const { policy } = view;
  const s = policy.settings;
  const yn = (b: boolean) => (b ? t('admin.yes') : t('admin.no'));
  const rows: [string, string][] = [
    [t('admin.setting.shareLinks'), t(`admin.setting.shareLinks.${s.shareLinks}`)],
    [t('admin.setting.shareLinkLimits'), t('admin.setting.shareLinkLimits.value', { days: s.shareLinkMaxDays, views: s.shareLinkMaxViews })],
    [t('admin.setting.minClient'), String(s.minClient)],
    [t('admin.setting.deviceStorage'), t(`admin.setting.deviceStorage.${s.deviceStorage}`)],
    [t('admin.setting.sshConfirm'), yn(s.sshConfirm)],
    [t('admin.setting.breachCheck'), yn(s.breachCheck)],
    [t('admin.setting.export'), yn(s.export)],
    [t('admin.setting.adminAccess'), yn(s.adminAccess)],
  ];
  return (
    <Card title={t('admin.policy')}>
      <p className="m-0 mb-2 text-sm">{t('admin.quorum', { threshold: policy.threshold, admins: policy.admins })}</p>
      {s.adminAccess && (
        <p className="m-0 mb-2 rounded-md bg-warn-soft px-2 py-1 text-sm text-warn">{t('admin.adminAccess')}</p>
      )}
      {!policy.supported && (
        <p role="alert" className="m-0 mb-2 rounded-md bg-bad-soft px-2 py-1 text-sm text-bad">
          {t('admin.unsupported', { keys: policy.unknownKeys.join(', ') })}
        </p>
      )}
      <dl className="m-0 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
        {rows.map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-muted">{k}</dt>
            <dd className="m-0">{v}</dd>
          </div>
        ))}
      </dl>
    </Card>
  );
}

/** The decoded change of a proposal as text (QU-4). */
function useChangeText(): (change: ProposalChange | null) => string {
  const { t } = useI18n();
  const yn = (b: boolean) => (b ? t('admin.yes') : t('admin.no'));
  const policyText = (s: PolicySettings) =>
    t('admin.change.set-policy', {
      shareLinks: t(`admin.setting.shareLinks.${s.shareLinks}`),
      export: yn(s.export),
      adminAccess: yn(s.adminAccess),
    });
  return (change) => {
    if (change === null) {
      return t('admin.change.unreadable');
    }
    switch (change.kind) {
      case 'set-role':
        return t('admin.change.set-role', { member: change.member, role: t(`admin.role.${change.role}`) });
      case 'remove-member':
        return t('admin.change.remove-member', { member: change.member });
      case 'add-member':
        return t('admin.change.add-member', { member: change.member, role: t(`admin.role.${change.role}`) });
      case 'set-threshold':
        return t('admin.change.set-threshold', { threshold: change.threshold });
      case 'set-policy':
        return policyText(change.settings);
      case 'other':
        return t('admin.change.other', { type: change.type });
    }
  };
}

function Proposals({
  admin,
  orgId,
  proposals,
  onChanged,
}: {
  admin: AdminBackend;
  orgId: string;
  proposals: ProposalView[];
  onChanged: () => void;
}) {
  const { t, tp, relative } = useI18n();
  const now = useNow();
  const notify = useToast();
  const fail = useFailure();
  const text = useChangeText();
  const [confirm, setConfirm] = useState<ConfirmRequest | null>(null);
  if (proposals.length === 0) {
    return <p className="m-0 text-sm text-muted">{t('admin.proposals.empty')}</p>;
  }
  const approve = (p: ProposalView) => {
    setConfirm({
      title: t('admin.approve.title'),
      body: t('admin.approve.body', { change: text(p.change) }),
      confirm: t('admin.approve'),
      onConfirm: () => {
        setConfirm(null);
        admin.approveProposal(orgId, p.id).then((r) => {
          notify(r.appended ? t('admin.approve.appended') : t('admin.approve.done', { count: r.approvals, threshold: r.threshold }));
          onChanged();
        }, fail);
      },
    });
  };
  const withdraw = (p: ProposalView, cancel: boolean) => {
    const key = cancel ? 'cancel' : 'withdraw';
    setConfirm({
      title: t(`admin.${key}.title`),
      body: t(`admin.${key}.body`),
      confirm: t(`admin.${key}`),
      onConfirm: () => {
        setConfirm(null);
        admin.withdrawProposal(orgId, p.id, cancel).then(() => {
          notify(t(`admin.${key}.done`));
          onChanged();
        }, fail);
      },
    });
  };
  return (
    <>
      <ul className="m-0 list-none p-0">
        {proposals.map((p) => (
          <li key={p.id} className="flex flex-col gap-1 border-b border-line py-2 last:border-b-0">
            <div className="flex items-center gap-2">
              <Badge tone={statusTone[p.status]}>{t(`admin.proposal.status.${p.status}`)}</Badge>
              <b className="min-w-0 flex-1 text-sm">{text(p.change)}</b>
            </div>
            <span className="text-[12.5px] text-muted">
              {[
                t('admin.proposal.approvals', { count: p.approvers.length, threshold: p.threshold }),
                p.approvers.length > 0 ? t('admin.proposal.approvers', { names: p.approvers.join(', ') }) : null,
                p.expiresAt === null ? null : t('admin.proposal.expires', { when: relative(p.expiresAt, now) }),
              ]
                .filter((x) => x !== null)
                .join(' · ')}
            </span>
            {p.forged > 0 && <span className="text-[12.5px] text-bad">{tp('admin.proposal.forged', p.forged)}</span>}
            {p.approvedByMe && <span className="text-[12.5px] text-muted">{t('admin.proposal.mine')}</span>}
            <div className="flex gap-2">
              {p.status === 'open' && !p.approvedByMe && (
                <Button
                  onClick={() => {
                    approve(p);
                  }}
                >
                  {t('admin.approve')}
                </Button>
              )}
              <Button
                onClick={() => {
                  withdraw(p, false);
                }}
              >
                {t('admin.withdraw')}
              </Button>
              {p.status === 'open' && (
                <Button
                  onClick={() => {
                    withdraw(p, true);
                  }}
                >
                  {t('admin.cancel')}
                </Button>
              )}
            </div>
          </li>
        ))}
      </ul>
      <ConfirmDialog
        request={confirm}
        onCancel={() => {
          setConfirm(null);
        }}
      />
    </>
  );
}

function Member({ member, onCheck }: { member: OrgMemberView; onCheck: ((accountId: string) => void) | undefined }) {
  const { t } = useI18n();
  return (
    <li className="flex flex-wrap items-center gap-2 border-b border-line py-2 text-sm last:border-b-0">
      <b>{member.name}</b>
      <Badge>{t(`admin.role.${member.role}`)}</Badge>
      <Badge tone={member.pin === 'seen' ? 'warn' : 'neutral'}>{t(`admin.member.pin.${member.pin}`)}</Badge>
      <span className="text-[12.5px] text-muted">
        {t('admin.member.devices', {
          hardware: member.hardwareDevices,
          software: member.softwareDevices,
          passkeys: member.passkeys,
          codes: member.recoveryCodes,
        })}
      </span>
      {onCheck !== undefined && (member.pin === 'tofu' || member.pin === 'seen') && (
        <Button
          size="sm"
          className="ml-auto"
          onClick={() => {
            onCheck(member.accountId);
          }}
        >
          {t('contacts.check')}
        </Button>
      )}
    </li>
  );
}

function Invitation({ invitation }: { invitation: InvitationView }) {
  const { t } = useI18n();
  const account = invitation.account ?? '';
  return (
    <li className="border-b border-line py-1.5 text-sm last:border-b-0">
      {invitation.state === 'open' ? t('admin.invitation.open') : t(`admin.invitation.${invitation.state}`, { account })}
    </li>
  );
}

function Access({ access }: { access: VaultAccessView[] }) {
  const { t } = useI18n();
  return (
    <>
      {access.length === 0 && <p className="m-0 text-sm text-muted">{t('admin.access.empty')}</p>}
      {access.map((v) => (
        <div key={v.vaultId} className="mb-2">
          <h4 className="m-0 text-sm font-semibold">{v.vaultName}</h4>
          <ul className="m-0 list-none p-0">
            {v.principals.map((p) => (
              <li key={p.name} className="flex items-center gap-2 py-1 text-sm">
                <span>{p.name}</span>
                <Badge>{t(`admin.access.vaultRole.${p.role}`)}</Badge>
                {!p.orgMember && <Badge tone="warn">{t('admin.access.former')}</Badge>}
              </li>
            ))}
          </ul>
        </div>
      ))}
      <p className="m-0 mt-1 text-[12.5px] text-muted">{t('admin.access.hint')}</p>
    </>
  );
}

function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-line bg-panel px-4 py-3.5">
      <h3 className="m-0 mb-2 text-sm font-semibold">{title}</h3>
      {children}
    </section>
  );
}
