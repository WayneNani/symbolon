import { useCallback, useState, type ReactNode } from 'react';
import { useBackend } from '../backend/context';
import type { ContactView } from '../backend/contacts-types';
import type { DirectorySuggestion, OffboardResult, OrgGroupView } from '../backend/family-types';
import type { AdminBackend, LeftMember, OrgAdminView, OrgSummary, VaultAccessView } from '../backend/types';
import { EmptyState, ErrorState, LoadingState } from '../components/common';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Select } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { VerifyContactDialog } from './ContactsView';
import { RequestAccessDialog } from './AccessRequests';
import { DirectoryDialog, Suggestions } from './OrgDirectory';
import { AdmitDialog, CreateOrgDialog, InvitationDialog, JoinOrgDialog } from './OrgJoin';
import { GroupDialog, LeftDialog, Members, RemoveMemberDialog } from './OrgMembers';
import { Proposals, StuckLog } from './OrgProposals';
import { Rules, RulesDialog, ThresholdDialog } from './OrgRules';

/**
 * Families and organisations (spec/05 §8, 13 §4): what waits for the user first, then members and groups, then the rules
 * and who holds the vaults. A plain member sees the same page without the actions. Everything is computed by the backend
 * from validated logs; the UI only shows it and asks before signing.
 */
export function AdminView({ admin }: { admin: AdminBackend }) {
  const { t } = useI18n();
  const { contacts, sharing } = useBackend();
  const loadOrgs = useCallback(() => admin.listOrgs(), [admin]);
  const { state, reload } = useAsync(loadOrgs);
  const [chosen, setChosen] = useState<string | null>(null);
  const [dialog, setDialog] = useState<'create' | 'join' | 'access' | null>(null);
  const [owner, setOwner] = useState<ContactView | null>(null);
  const orgs = state.status === 'ok' ? state.data : [];
  const org = orgs.find((o) => o.id === chosen) ?? orgs[0];
  const close = () => {
    setDialog(null);
  };
  const open = (orgId: string) => {
    close();
    setChosen(orgId);
    reload();
  };
  const start = (
    <>
      <Button
        onClick={() => {
          setDialog('create');
        }}
      >
        {t('family.create')}
      </Button>
      <Button
        onClick={() => {
          setDialog('join');
        }}
      >
        {t('family.join')}
      </Button>
    </>
  );
  return (
    <section aria-labelledby="admin-heading" className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px] text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <h2 id="admin-heading" className="m-0 mr-auto text-xl font-semibold">
          {t('admin.title')}
        </h2>
        {org !== undefined && start}
        {sharing !== undefined && org !== undefined && (
          <Button
            onClick={() => {
              setDialog('access');
            }}
          >
            {t('access.request')}
          </Button>
        )}
      </div>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && org === undefined && (
        <EmptyState icon="users" title={t('family.none')} body={t('family.none.body')}>
          <div className="flex gap-2">{start}</div>
        </EmptyState>
      )}
      {orgs.length > 1 && (
        <Select
          aria-label={t('admin.org')}
          className="max-w-72 flex-none self-start"
          value={org?.id}
          onChange={(event) => {
            setChosen(event.target.value);
          }}
        >
          {orgs.map((o) => (
            <option key={o.id} value={o.id}>
              {o.name}
            </option>
          ))}
        </Select>
      )}
      {org?.myRole === 'waiting' && <Pending org={org} />}
      {org !== undefined && org.myRole !== 'waiting' && <Org key={org.id} admin={admin} orgId={org.id} />}
      {sharing !== undefined && dialog === 'access' && <RequestAccessDialog sharing={sharing} onClose={close} />}
      {dialog === 'create' && <CreateOrgDialog admin={admin} onClose={close} onCreated={open} />}
      {dialog === 'join' && (
        <JoinOrgDialog
          admin={admin}
          onClose={close}
          onJoined={(joined) => {
            open(joined.orgId);
            setOwner(joined.owner);
          }}
        />
      )}
      {contacts !== undefined && (
        <VerifyContactDialog
          contacts={contacts}
          contact={owner}
          onClose={() => {
            setOwner(null);
          }}
          onVerified={reload}
        />
      )}
    </section>
  );
}

/** An org that has not admitted the account. */
function Pending({ org }: { org: OrgSummary }) {
  const { t } = useI18n();
  return (
    <Card title={`${org.name}: ${t('family.me.waiting')}`}>
      <p className="m-0">{t('family.pending.body')}</p>
    </Card>
  );
}

function Org({ admin, orgId }: { admin: AdminBackend; orgId: string }) {
  const load = useCallback(() => admin.getOrgAdmin(orgId), [admin, orgId]);
  const { state, reload } = useAsync(load);
  const fail = useFailure();
  const [left, setLeft] = useState<{ member: LeftMember; result: OffboardResult } | null>(null);
  // What somebody who left could read is shown even if the view cannot load again.
  return (
    <>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <OrgDetails
          admin={admin}
          view={state.data}
          onChanged={reload}
          onLeft={(member, result) => {
            setLeft({ member, result });
          }}
        />
      )}
      {left !== null && (
        <LeftDialog
          name={left.member.name}
          result={left.result}
          onRetry={() => {
            admin.offboard(orgId, left.member.accountId).then((result) => {
              setLeft({ ...left, result });
              reload();
            }, fail);
          }}
          onClose={() => {
            setLeft(null);
          }}
        />
      )}
    </>
  );
}

type OrgDialog =
  | { kind: 'invitation'; code: string }
  | { kind: 'admit'; contact: ContactView }
  | { kind: 'remove'; member: LeftMember; left: boolean }
  | { kind: 'group'; group: OrgGroupView | null }
  | { kind: 'rules' }
  | { kind: 'threshold' }
  | { kind: 'directory' };

function OrgDetails({ admin, view, onChanged, onLeft }: {
  admin: AdminBackend;
  view: OrgAdminView;
  onChanged: () => void;
  onLeft: (member: LeftMember, result: OffboardResult) => void;
}) {
  const { t, tp } = useI18n();
  const contacts = useBackend().contacts;
  const notify = useToast();
  const fail = useFailure();
  const [dialog, setDialog] = useState<OrgDialog | null>(null);
  const [comparing, setComparing] = useState<ContactView | null>(null);
  const [suggestions, setSuggestions] = useState<DirectorySuggestion[] | null>(null);
  const org = view.org;
  // A stuck log takes no change before its release (spec/03 AN-4).
  const manage = org.myRole !== 'member' && view.waiting.length === 0;
  const applicants = view.invitations.filter((i) => i.state === 'waiting');
  const open = view.invitations.filter((i) => i.state === 'open').length;
  const close = () => {
    setDialog(null);
  };
  const done = () => {
    close();
    onChanged();
  };
  const compare =
    contacts === undefined
      ? undefined
      : (accountId: string) => {
          contacts.listContacts().then((list) => {
            setComparing(list.find((c) => c.accountId === accountId) ?? null);
          }, fail);
        };
  const invite = () => {
    admin.invite(org.id).then((code) => {
      setDialog({ kind: 'invitation', code });
      onChanged();
    }, fail);
  };
  const meet = (accountId: string) => {
    admin.meetApplicant(org.id, accountId).then((contact) => {
      setDialog({ kind: 'admit', contact });
    }, fail);
  };
  const remove = (accountId: string) => {
    const member = view.members.find((m) => m.accountId === accountId);
    if (member !== undefined) {
      setDialog({ kind: 'remove', member, left: false });
    }
  };
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <p className="m-0 flex-1 text-muted">
          <b className="text-ink">{org.name}</b> · {t(`family.me.${org.myRole}`)} · {tp('family.members', view.members.length)}
        </p>
        {manage && (
          <Button variant="primary" onClick={invite}>
            {t('family.invite')}
          </Button>
        )}
      </div>
      {view.waiting.length > 0 && <StuckLog admin={admin} view={view} onChanged={onChanged} />}
      {manage && applicants.length > 0 && (
        <Card title={t('family.applicants')}>
          <ul className="m-0 list-none p-0">
            {applicants.map((i) => (
              <li key={i.id} className="flex flex-wrap items-center gap-2 border-t border-line py-2 first:border-t-0">
                <span className="min-w-0 flex-1">{t('family.applicant', { name: i.account ?? '' })}</span>
                <Button
                  size="sm"
                  variant="primary"
                  aria-label={t('family.admit.label', { name: i.account ?? '' })}
                  onClick={() => {
                    meet(i.accountId ?? '');
                  }}
                >
                  {t('family.admit')}
                </Button>
              </li>
            ))}
          </ul>
        </Card>
      )}
      {view.proposals.length > 0 && (
        <Card title={t('admin.proposals')}>
          <Proposals admin={admin} orgId={org.id} proposals={view.proposals} onChanged={onChanged} />
        </Card>
      )}
      {suggestions !== null && (
        <Card
          title={t('family.directory.result')}
          action={
            <Button
              size="sm"
              onClick={() => {
                setSuggestions(null);
              }}
            >
              {t('family.close')}
            </Button>
          }
        >
          <Suggestions
            // What was done since the comparison is no suggestion any more.
            suggestions={suggestions.filter(
              (s) =>
                (s.kind !== 'offboard' || view.members.some((m) => m.accountId === s.accountId)) &&
                (s.kind !== 'admit' || applicants.some((i) => i.accountId === s.accountId)),
            )}
            onInvite={invite}
            onAdmit={meet}
            onRemove={remove}
          />
        </Card>
      )}
      <Card
        title={t('admin.members')}
        action={
          manage && (
            <Button
              size="sm"
              onClick={() => {
                setDialog({ kind: 'directory' });
              }}
            >
              {t('family.directory')}
            </Button>
          )
        }
      >
        <Members admin={admin} view={view} manage={manage} onCompare={compare} onRemove={remove} onChanged={onChanged} />
        {open > 0 && <p className="m-0 mt-2 text-xs text-muted">{tp('family.invited', open)}</p>}
      </Card>
      {manage && view.left.length > 0 && (
        <Card title={t('family.gone')}>
          <ul className="m-0 list-none p-0">
            {view.left.map((m) => (
              <li key={m.accountId} className="flex flex-wrap items-center gap-2 border-t border-line py-2 first:border-t-0">
                <span className="min-w-0 flex-1">{m.name}</span>
                <Button
                  size="sm"
                  aria-label={t('family.gone.label', { name: m.name })}
                  onClick={() => {
                    setDialog({ kind: 'remove', member: m, left: true });
                  }}
                >
                  {t('family.gone.open')}
                </Button>
              </li>
            ))}
          </ul>
        </Card>
      )}
      <Card
        title={t('family.groups')}
        action={
          manage && (
            <Button
              size="sm"
              onClick={() => {
                setDialog({ kind: 'group', group: null });
              }}
            >
              {t('family.group.new')}
            </Button>
          )
        }
      >
        <Groups
          view={view}
          manage={manage}
          onEdit={(group) => {
            setDialog({ kind: 'group', group });
          }}
        />
      </Card>
      <Card title={t('family.rules')}>
        <Rules
          policy={view.policy}
          manage={manage}
          onRules={() => {
            setDialog({ kind: 'rules' });
          }}
          onThreshold={() => {
            setDialog({ kind: 'threshold' });
          }}
        />
      </Card>
      <Card
        title={t('admin.access')}
        action={
          manage &&
          view.policy.settings.some((s) => s.key === 'admin_access' && s.new === 'true') && (
            <Button
              size="sm"
              onClick={() => {
                admin.grantVaultAdmins(org.id).then((grants) => {
                  notify(
                    grants.length === 0
                      ? t('family.grant.none')
                      : t('family.grant.done', { list: grants.map((g) => `${g.account} (${g.vault})`).join(', ') }),
                  );
                  onChanged();
                }, fail);
              }}
            >
              {t('family.grant')}
            </Button>
          )
        }
      >
        <Access access={view.access} />
      </Card>
      {dialog?.kind === 'invitation' && <InvitationDialog admin={admin} code={dialog.code} onClose={close} />}
      {dialog?.kind === 'admit' && <AdmitDialog admin={admin} org={org} contact={dialog.contact} onClose={close} onAdmitted={done} />}
      {dialog?.kind === 'remove' && (
        <RemoveMemberDialog
          admin={admin}
          org={org}
          member={dialog.member}
          left={dialog.left}
          onClose={close}
          onDone={(result) => {
            done();
            if (result !== null) {
              onLeft(dialog.member, result);
            }
          }}
        />
      )}
      {dialog?.kind === 'group' && <GroupDialog admin={admin} view={view} group={dialog.group} onClose={done} onDone={done} />}
      {dialog?.kind === 'rules' && <RulesDialog admin={admin} view={view} onClose={close} onDone={done} />}
      {dialog?.kind === 'threshold' && <ThresholdDialog admin={admin} view={view} onClose={done} onDone={done} />}
      {dialog?.kind === 'directory' && (
        <DirectoryDialog
          admin={admin}
          orgId={org.id}
          onClose={close}
          onCompared={(list) => {
            setSuggestions(list);
            close();
          }}
        />
      )}
      {contacts !== undefined && (
        <VerifyContactDialog
          contacts={contacts}
          contact={comparing}
          onClose={() => {
            setComparing(null);
          }}
          onVerified={onChanged}
        />
      )}
    </>
  );
}

function Groups({ view, manage, onEdit }: { view: OrgAdminView; manage: boolean; onEdit: (group: OrgGroupView) => void }) {
  const { t } = useI18n();
  const me = view.members.find((m) => m.pin === 'me')?.accountId ?? '';
  const name = (id: string) => view.members.find((m) => m.accountId === id)?.name;
  if (view.groups.length === 0) {
    return <p className="m-0 text-muted">{t('family.groups.none')}</p>;
  }
  return (
    <ul className="m-0 list-none p-0">
      {view.groups.map((g) => (
        <li key={g.groupId} className="flex flex-wrap items-center gap-2 border-t border-line py-2 first:border-t-0">
          <div className="min-w-0 flex-1">
            <b>{g.name}</b>
            <div className="text-xs text-muted">{g.members.map(name).join(', ') || t('family.group.empty')}</div>
          </div>
          {(manage || (view.waiting.length === 0 && g.managers.includes(me))) && (
            <Button
              size="sm"
              aria-label={t('family.group.edit.label', { group: g.name })}
              onClick={() => {
                onEdit(g);
              }}
            >
              {t('family.group.edit')}
            </Button>
          )}
        </li>
      ))}
    </ul>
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

function Card({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-line bg-panel px-4 py-3.5">
      <div className="mb-2 flex items-center gap-2">
        <h3 className="m-0 flex-1 text-sm font-semibold">{title}</h3>
        {action}
      </div>
      {children}
    </section>
  );
}
