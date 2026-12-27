import type { AdminBackend, OrgAdminView, ProposalChange, ProposalView } from '../backend/types';
import { useConfirm } from '../components/confirm';
import { ChangeDetails } from '../components/orgchange';
import { useFailure, useToast } from '../components/toast';
import { Badge, type Tone } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { useNow } from '../lib/useNow';

const statusTone: Record<ProposalView['status'], Tone> = { open: 'accent', stale: 'neutral', expired: 'neutral', invalid: 'bad' };

/**
 * A stuck org log (spec/03 AN-4): the entries it waits for and the release, after the CLI's question (`symbolon org
 * release`). The backend signs only on the position this view showed.
 */
export function StuckLog({ admin, view, onChanged }: { admin: AdminBackend; view: OrgAdminView; onChanged: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const { ask, dialog } = useConfirm();
  const names = [...new Set(view.waiting.map((w) => w.account))].join(', ');
  const release = () => {
    ask({
      title: t('admin.release.title', { names }),
      body: t('admin.release.body', { names }),
      confirm: t('admin.release'),
      onConfirm: () => {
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
      {view.org.myRole !== 'member' && (
        <Button size="sm" onClick={release}>
          {t('admin.release')}
        </Button>
      )}
      {dialog}
    </section>
  );
}

/** The decoded change of a proposal in one line (QU-4); ChangeDetails shows the rest. */
function useChangeText(): (change: ProposalChange | null) => string {
  const { t, tp } = useI18n();
  const role = (r: string) => (r === 'owner' || r === 'admin' || r === 'member' ? t(`admin.role.${r}`) : r);
  return (change) => {
    if (change === null) {
      return t('admin.change.unreadable');
    }
    switch (change.kind) {
      case 'set-role':
        return t('admin.change.set-role', { member: change.member, role: role(change.role), oldRole: role(change.oldRole) });
      case 'remove-member':
        return t('admin.change.remove-member', { member: change.member, oldRole: role(change.oldRole) });
      case 'add-member':
        return t('admin.change.add-member', { member: change.member, role: role(change.role) });
      case 'set-threshold':
        return t('admin.change.set-threshold', { threshold: change.threshold, oldThreshold: change.oldThreshold });
      case 'set-policy':
        return tp('admin.change.set-policy', change.settings.filter((s) => s.changed).length);
      case 'resolve-fork':
        return t('admin.change.resolve-fork', { seq: change.seq });
      case 'other':
        return t('admin.change.other', { type: change.type });
    }
  };
}

/** Proposals that need more signatures, with approve and withdraw (spec/13 QR-4 to QR-7). */
export function Proposals({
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
  const { ask, dialog } = useConfirm();
  const approve = (p: ProposalView) => {
    ask({
      title: t('admin.approve.title'),
      body: t('admin.approve.body', { change: text(p.change) }),
      details: <ChangeDetails change={p.change} />,
      confirm: t('admin.approve'),
      onConfirm: () => {
        admin.approveProposal(orgId, p.id).then((r) => {
          notify(r.appended ? t('admin.approve.appended') : t('admin.approve.done', { count: r.approvals, threshold: r.threshold }));
          onChanged();
        }, fail);
      },
    });
  };
  const withdraw = (p: ProposalView, cancel: boolean) => {
    const key = cancel ? 'cancel' : 'withdraw';
    ask({
      title: t(`admin.${key}.title`),
      body: t(`admin.${key}.body`),
      confirm: t(`admin.${key}`),
      onConfirm: () => {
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
            <ChangeDetails change={p.change} />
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
              {p.status === 'open' && !p.approvedByMe && p.change !== null && p.change.kind !== 'other' && (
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
      {dialog}
    </>
  );
}
