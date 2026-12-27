import { useCallback, useId, useState } from 'react';
import type { OffboardResult, OffboardVault, OrgGroupView } from '../backend/family-types';
import {
  ERROR_CODES,
  type AdminBackend,
  type ApprovalResult,
  type BackendErrorCode,
  type LeftMember,
  type OrgAdminView,
  type OrgMemberView,
  type OrgRole,
  type OrgSummary,
} from '../backend/types';
import { useConfirm } from '../components/confirm';
import { Choice, FormDialog, TextField } from '../components/formdialog';
import { ExposedList, RemovalWarnings } from '../components/removal';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { Select } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

const ROLES: readonly OrgRole[] = ['owner', 'admin', 'member'];

/** Says whether a change is in effect or waits for more signatures (spec/13 QR-6). */
export function useOutcome(): (result: ApprovalResult, done: string) => void {
  const { t } = useI18n();
  const notify = useToast();
  return (result, done) => {
    notify(result.appended ? done : t('family.proposed', { count: result.approvals, threshold: result.threshold }));
  };
}

/** The members with their role and devices (spec/13 AV-1) and, for owners and admins, what can be done with each. */
export function Members({ admin, view, manage, onCompare, onRemove, onChanged }: {
  admin: AdminBackend;
  view: OrgAdminView;
  manage: boolean;
  /** Undefined without contacts: nothing can be compared (spec/13 AV-7a). */
  onCompare: ((accountId: string) => void) | undefined;
  onRemove: (accountId: string) => void;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const outcome = useOutcome();
  const { ask, dialog } = useConfirm();
  const idp = view.policy.settings.some((s) => s.key === 'idp.issuer' && s.new !== null);
  const setRole = (member: OrgMemberView, role: OrgRole) => {
    ask({
      title: t('family.role.title', { name: member.name, role: t(`admin.role.${role}`) }),
      body: `${t('family.role.now', { role: t(`admin.role.${member.role}`) })} ${t(`family.role.${role}`, { name: member.name })}`,
      confirm: t('family.role.submit'),
      onConfirm: () => {
        admin.setRole(view.org.id, member.accountId, role).then((r) => {
          outcome(r, t('family.role.done', { name: member.name, role: t(`admin.role.${role}`) }));
          onChanged();
        }, (error: unknown) => {
          fail(error);
          onChanged(); // somebody else may have changed the org since it was shown
        });
      },
    });
  };
  const reset = (member: OrgMemberView) => {
    ask({
      title: t('family.idp.title', { name: member.name }),
      body: t('family.idp.body', { name: member.name }),
      confirm: t('family.idp.reset'),
      onConfirm: () => {
        admin.resetIdP(view.org.id, member.accountId).then(() => {
          notify(t('family.idp.done', { name: member.name }));
        }, fail);
      },
    });
  };
  return (
    <>
      <ul className="m-0 list-none p-0">
        {view.members.map((m) => {
          const other = manage && m.pin !== 'me';
          return (
            <li key={m.accountId} className="flex flex-wrap items-center gap-2 border-t border-line py-2 first:border-t-0">
              <div className="min-w-0 flex-1 basis-56">
                <b>{m.name}</b>{' '}
                {m.pin === 'me' ? <Badge>{t('admin.member.pin.me')}</Badge> : <Badge tone={m.pin === 'verified' ? 'ok' : 'warn'}>{t(`contacts.pin.${m.pin}`)}</Badge>}
                <div className="text-xs text-muted">
                  {t('admin.member.devices', {
                    hardware: m.hardwareDevices,
                    software: m.softwareDevices,
                    passkeys: m.passkeys,
                    codes: m.recoveryCodes,
                  })}
                  {m.emergencyAccess > 0 && t('admin.member.emergency')}
                </div>
              </div>
              {onCompare !== undefined && m.pin !== 'me' && m.pin !== 'verified' && (
                <Button
                  size="sm"
                  aria-label={t('sharing.compare.label', { name: m.name })}
                  onClick={() => {
                    onCompare(m.accountId);
                  }}
                >
                  {t('sharing.compare')}
                </Button>
              )}
              {other && idp && (
                <Button
                  size="sm"
                  aria-label={t('family.idp.label', { name: m.name })}
                  onClick={() => {
                    reset(m);
                  }}
                >
                  {t('family.idp.reset')}
                </Button>
              )}
              {other ? (
                <Select
                  className="max-w-32"
                  aria-label={t('family.role.label', { name: m.name })}
                  value={m.role}
                  onChange={(event) => {
                    setRole(m, event.target.value as OrgRole);
                  }}
                >
                  {ROLES.map((r) => (
                    <option key={r} value={r}>
                      {t(`admin.role.${r}`)}
                    </option>
                  ))}
                </Select>
              ) : (
                <Badge>{t(`admin.role.${m.role}`)}</Badge>
              )}
              {other && (
                <Button
                  size="sm"
                  variant="danger"
                  aria-label={t('family.remove.label', { name: m.name })}
                  onClick={() => {
                    onRemove(m.accountId);
                  }}
                >
                  {t('family.remove')}
                </Button>
              )}
            </li>
          );
        })}
      </ul>
      {dialog}
    </>
  );
}

/**
 * Removes a member: from the org and every org vault the account administers (offboarding, spec/13 OB-1), or from the org
 * alone. What the first accepts, and which vaults it cannot reach, is shown before. For somebody who left it goes on.
 */
export function RemoveMemberDialog({ admin, org, member, left, onClose, onDone }: {
  admin: AdminBackend;
  org: OrgSummary;
  member: LeftMember;
  left: boolean;
  onClose: () => void;
  /** null: the member left the org alone. */
  onDone: (result: OffboardResult | null) => void;
}) {
  const { t } = useI18n();
  const outcome = useOutcome();
  const group = useId();
  const [all, setAll] = useState(true);
  const preview = useAsync(useCallback(() => admin.previewOffboard(org.id, member.accountId), [admin, org.id, member.accountId])).state;
  const name = { name: member.name };
  return (
    <FormDialog
      title={left ? t('family.left.title', name) : t('family.remove.title', name)}
      description={left ? t('family.left.continue', name) : t('family.remove.body', { ...name, org: org.name })}
      submit={left ? t('family.rules.next') : t('family.remove.submit')}
      danger
      // Without the preview nobody knows what the offboarding accepts.
      ready={!all || preview.status === 'ok'}
      send={() =>
        all
          ? admin.offboard(org.id, member.accountId).then(onDone)
          : admin.removeMember(org.id, member.accountId).then((r) => {
              outcome(r, t('family.removed', { ...name, org: org.name }));
              onDone(null);
            })
      }
      onClose={onClose}
    >
      {!left && (
        <>
          <Choice
            name={group}
            checked={all}
            title={t('family.remove.all')}
            hint={t('family.remove.all.hint')}
            onChoose={() => {
              setAll(true);
            }}
          />
          <Choice
            name={group}
            checked={!all}
            title={t('family.remove.org')}
            hint={t('family.remove.org.hint')}
            onChoose={() => {
              setAll(false);
            }}
          />
        </>
      )}
      {all && preview.status === 'error' && <p className="m-0 text-bad">{t(`error.${preview.code}`)}</p>}
      {all && preview.status === 'ok' && (
        <div className="flex flex-col gap-1">
          {preview.data.vaults.length === 0 && <p className="m-0 text-muted">{t('family.remove.none', name)}</p>}
          <VaultLines vaults={preview.data.vaults} done={t('family.remove.vault')} />
          <RemovalWarnings preview={preview.data} />
        </div>
      )}
    </FormDialog>
  );
}

/** The org vaults of a leaving member: done, left to another admin, or failed. */
function VaultLines({ vaults, done }: { vaults: OffboardVault[]; done: string }) {
  const { t } = useI18n();
  const text = (v: OffboardVault): string => {
    if (v.error !== null) {
      const code: BackendErrorCode = ERROR_CODES.find((c) => c === v.error) ?? 'unknown';
      return t('family.left.failed', { reason: t(`error.${code}`) });
    }
    if (!v.kept) {
      return done;
    }
    return v.admins.length === 0 ? t('family.left.orphan') : t('family.left.kept', { names: v.admins.join(', ') });
  };
  return (
    <ul className="m-0 list-none p-0">
      {vaults.map((v, i) => (
        <li key={i} className={v.kept || v.error !== null ? 'text-warn' : undefined}>
          <b>{v.name}:</b> {text(v)}
        </li>
      ))}
    </ul>
  );
}

/** What an offboarding did, what is left to do, and the items to change (spec/13 OB-2, OB-3). */
export function LeftDialog({ name, result, onRetry, onClose }: {
  name: string;
  result: OffboardResult;
  /** Goes on with the vaults that failed: the member list does not show this account any more. */
  onRetry: () => void;
  onClose: () => void;
}) {
  const { t, tp } = useI18n();
  const failed = result.vaults.some((v) => v.error !== null);
  const open = failed || result.vaults.some((v) => v.kept);
  const { approval } = result;
  return (
    <Dialog open onOpenChange={onClose}>
      <DialogContent
        title={approval?.appended === false ? t('family.left.pending', { name }) : t('family.left.title', { name })}
        description={
          approval?.appended === false
            ? t('family.proposed', { count: approval.approvals, threshold: approval.threshold })
            : t('family.left.body')
        }
        className="w-[min(480px,calc(100vw-32px))]"
      >
        <div className="flex min-h-0 flex-col gap-2 overflow-y-auto px-[18px] pt-4 text-sm">
          <VaultLines vaults={result.vaults} done={t('family.left.done')} />
          {failed && <p className="m-0">{t('family.left.again')}</p>}
          {result.items.length > 0 && <p className="m-0">{tp('sharing.removed.body', result.items.length, { name })}</p>}
          {result.items.length === 0 && !open && <p className="m-0">{t('family.left.nothing', { name })}</p>}
          <ExposedList items={result.items} />
        </div>
        <div className="flex justify-end gap-2 px-[18px] py-3">
          {failed && <Button onClick={onRetry}>{t('error.retry')}</Button>}
          <DialogClose asChild>
            <Button variant="primary">{t('family.done')}</Button>
          </DialogClose>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** Creates or changes a group (spec/03 OL-3): who belongs to it, and who else may change that. */
export function GroupDialog({ admin, view, group, onClose, onDone }: {
  admin: AdminBackend;
  view: OrgAdminView;
  /** null: a new one. */
  group: OrgGroupView | null;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const notify = useToast();
  // A group that another admin made has no name on this account's devices; the start of its id stands for it.
  const named = group !== null && !group.groupId.startsWith(group.name);
  const [name, setName] = useState(named ? group.name : '');
  const [members, setMembers] = useState(group?.members ?? []);
  const [managers, setManagers] = useState(group?.managers ?? []);
  // A manager who is no admin changes the members, not who else may (03 OL-3).
  const manage = view.org.myRole !== 'member';
  return (
    <FormDialog
      title={group === null ? t('family.group.new') : t('family.group.edit.label', { group: group.name })}
      description={t('family.group.body')}
      submit={t('family.group.save')}
      ready={name.trim() !== ''}
      send={() =>
        admin.setGroup(view.org.id, group?.groupId ?? '', name.trim(), members, managers).then(() => {
          notify(t('family.group.saved', { group: name.trim() }));
          onDone();
        })
      }
      explain={(code) => (code === 'name-taken' ? t('error.name-taken') : null)}
      onClose={onClose}
    >
      {!named && <TextField label={t('family.group.name')} value={name} onChange={setName} />}
      <People legend={t('family.group.members')} members={view.members} chosen={members} onChange={setMembers} />
      {manage && (
        <People
          legend={t('family.group.managers')}
          // Owners and admins always may.
          members={view.members.filter((m) => m.role === 'member' || managers.includes(m.accountId))}
          chosen={managers}
          onChange={setManagers}
        />
      )}
    </FormDialog>
  );
}

function People({ legend, members, chosen, onChange }: { legend: string; members: OrgMemberView[]; chosen: string[]; onChange: (ids: string[]) => void }) {
  if (members.length === 0) {
    return null;
  }
  return (
    <fieldset className="m-0 flex flex-wrap gap-x-4 gap-y-1 border-0 p-0">
      <legend className="mb-1 p-0 text-xs font-medium text-muted">{legend}</legend>
      {members.map((m) => (
        <label key={m.accountId} className="flex items-center gap-1.5">
          <input
            type="checkbox"
            checked={chosen.includes(m.accountId)}
            onChange={(event) => {
              onChange(event.target.checked ? [...chosen, m.accountId] : chosen.filter((id) => id !== m.accountId));
            }}
          />
          {m.name}
        </label>
      ))}
    </fieldset>
  );
}
