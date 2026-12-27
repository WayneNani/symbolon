import { useCallback, useId, useState } from 'react';
import type { ContactView, ContactsBackend } from '../backend/contacts-types';
import type { ExposedItem, SharingBackend, VaultAccess, VaultGroup, VaultMember, VaultPerson, VaultRead, VaultRole } from '../backend/sharing-types';
import { errorCode } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { useConfirm } from '../components/confirm';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { Label, Select } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { AddContactDialog, VerifyContactDialog } from './ContactsView';

const ROLES: readonly VaultRole[] = ['read', 'write', 'admin'];

interface AccessProps {
  sharing: SharingBackend;
  contacts: ContactsBackend;
  vaultId: string;
  /** Back to the items of the vault. */
  onBack: () => void;
  onChanged: () => void;
}

/** Who holds a vault: adding people and groups, removing them, and what the server says was read (spec/05 §8, §9). */
export function AccessView({ sharing, contacts, vaultId, onBack, onChanged }: AccessProps) {
  const { t, tp } = useI18n();
  const fail = useFailure();
  const load = useCallback(() => sharing.getAccess(vaultId), [sharing, vaultId]);
  const { state, reload } = useAsync(load);
  const [dialog, setDialog] = useState<'add' | 'contact' | null>(null);
  const [comparing, setComparing] = useState<ContactView | null>(null);
  // A new contact is compared before the add dialog opens again: two dialogs that open at once hide each other.
  const [back, setBack] = useState(false);
  const [removed, setRemoved] = useState<{ name: string; items: ExposedItem[] } | null>(null);
  const { ask, dialog: question } = useConfirm();

  // What the removed could read is shown even if the view cannot load again: nothing else names it later.
  const result = (
    <RemovedDialog
      removed={removed}
      onClose={() => {
        setRemoved(null);
      }}
    />
  );
  if (state.status !== 'ok') {
    return (
      <>
        {state.status === 'loading' ? <LoadingState /> : <ErrorState code={state.code} onRetry={reload} />}
        {result}
      </>
    );
  }
  const access = state.data;
  const refresh = () => {
    reload();
    onChanged();
  };
  const compare = (accountId: string) => {
    contacts.listContacts().then((list) => {
      setComparing(list.find((c) => c.accountId === accountId) ?? null);
    }, fail);
  };

  // What the removal accepts beside it is shown before the user decides (spec/05 RV-9).
  const remove = (name: string, people: VaultMember[]) => {
    const ids = people.map((p) => p.accountId);
    sharing.previewRemoval(vaultId, ids).then((preview) => {
      ask({
        title: t('sharing.remove.title', { name }),
        body: t('sharing.remove.body', { name }),
        details: (people.length > 1 || people.some((p) => p.role === 'admin') || preview.unknown || preview.changes.length > 0) && (
          <div className="flex flex-col gap-1 text-sm">
            {people.length > 1 && <p className="m-0">{t('sharing.remove.people', { names: people.map((p) => p.name).join(', ') })}</p>}
            {people
              .filter((p) => p.role === 'admin')
              .map((p) => (
                <p key={p.accountId} className="m-0 text-warn">
                  {t('sharing.remove.admin', { name: p.name })}
                </p>
              ))}
            {preview.unknown && <p className="m-0 text-warn">{t('sharing.remove.unknown')}</p>}
            {preview.changes.length > 0 && (
              <>
                <p className="m-0 text-warn">{t('sharing.remove.waiting')}</p>
                <ul className="m-0 list-disc pl-5">
                  {preview.changes.map((c) => (
                    <li key={c.seq}>{t('sharing.remove.change', { seq: c.seq, account: c.account })}</li>
                  ))}
                </ul>
              </>
            )}
          </div>
        ),
        confirm: t('sharing.remove'),
        onConfirm: () => {
          sharing.remove(vaultId, ids).then(
            (items) => {
              setRemoved({ name, items });
              refresh();
            },
            (error: unknown) => {
              fail(error);
              refresh(); // the entries may be written already
            },
          );
        },
      });
    }, fail);
  };

  return (
    <section aria-labelledby="access-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px] text-sm">
      <div className="flex flex-wrap items-start gap-2">
        <div className="min-w-0 flex-1">
          <h2 id="access-heading" className="m-0 text-xl font-semibold">
            {t('sharing.open.label', { vault: access.name })}
          </h2>
          <p className="m-0 text-muted">
            {ownerText(access, t)} {access.members.length === 0 ? t('sharing.count.none') : tp('sharing.count', access.members.length)}
          </p>
        </div>
        <Button onClick={onBack}>{t('sharing.back')}</Button>
        {access.manage && (
          <Button
            variant="primary"
            disabled={access.machines > 0}
            onClick={() => {
              setDialog('add');
            }}
          >
            {t('sharing.add')}
          </Button>
        )}
      </div>
      {access.machines > 0 && <p className="m-0">{tp('sharing.machines', access.machines)}</p>}
      <ul className="m-0 flex list-none flex-col rounded-xl border border-line bg-panel px-4 py-1">
        <li className="flex items-center gap-3 py-2">
          <b className="flex-1">{t('sharing.me')}</b>
          <Badge>{t(`sharing.role.${access.role}`)}</Badge>
        </li>
        {access.members.map((member) => (
          <MemberRow
            key={member.accountId}
            member={member}
            groups={access.groups}
            onCompare={() => {
              compare(member.accountId);
            }}
            onRemove={
              access.manage
                ? () => {
                    remove(member.name, [member]);
                  }
                : null
            }
          />
        ))}
        {access.groups
          .filter((group) => group.holding.length > 1)
          .map((group) => (
            <li key={groupKey(group)} className="flex items-center gap-3 border-t border-line py-2">
              <span className="flex-1">
                {t('sharing.group', { group: group.name })}{' '}
                <span className="text-muted">({tp('sharing.group.holding', group.holding.length)})</span>
              </span>
              <Button
                size="sm"
                variant="danger"
                aria-label={t('sharing.remove.label', { name: t('sharing.group', { group: group.name }) })}
                onClick={() => {
                  remove(
                    t('sharing.group', { group: group.name }),
                    access.members.filter((m) => group.holding.includes(m.accountId)),
                  );
                }}
              >
                {t('sharing.remove')}
              </Button>
            </li>
          ))}
      </ul>
      {access.role === 'admin' && <Reads key={vaultId} sharing={sharing} vaultId={vaultId} />}
      <p className="m-0 text-xs text-muted">{t(access.manage ? 'sharing.role.change' : 'sharing.readonly')}</p>
      <Dialog
        open={dialog === 'add'}
        onOpenChange={() => {
          setDialog(null);
        }}
      >
        {dialog === 'add' && (
          <DialogContent
            title={t('sharing.add.title', { vault: access.name })}
            description={t('sharing.add.body')}
            className="w-[min(460px,calc(100vw-32px))]"
          >
            <AddForm
              sharing={sharing}
              vaultId={vaultId}
              access={access}
              onCompare={compare}
              onContact={() => {
                setDialog('contact');
              }}
              onStale={refresh}
              onDone={() => {
                setDialog(null);
                refresh();
              }}
            />
          </DialogContent>
        )}
      </Dialog>
      <AddContactDialog
        contacts={contacts}
        open={dialog === 'contact'}
        onClose={() => {
          setDialog('add');
        }}
        onAdded={(contact) => {
          setDialog(null);
          setBack(true);
          setComparing(contact);
          reload();
        }}
      />
      <VerifyContactDialog
        contacts={contacts}
        contact={comparing}
        onClose={() => {
          setComparing(null);
          setBack(false);
          setDialog(back ? 'add' : dialog);
        }}
        onVerified={reload}
      />
      {question}
      {result}
    </section>
  );
}

const personKey = (p: VaultPerson) => `p:${p.accountId}`;
const groupKey = (g: VaultGroup) => `g:${g.orgId}/${g.groupId}`;

function ownerText(access: VaultAccess, t: ReturnType<typeof useI18n>['t']): string {
  return access.owner === '' ? t('sharing.owner.me') : t('sharing.owner.other', { owner: access.owner });
}

function MemberRow({ member, groups, onCompare, onRemove }: {
  member: VaultMember;
  groups: VaultGroup[];
  onCompare: () => void;
  /** null: the account may not change who holds the vault. */
  onRemove: (() => void) | null;
}) {
  const { t, dateTime } = useI18n();
  const via = groups.filter((g) => g.holding.includes(member.accountId)).map((g) => g.name);
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-line py-2">
      <div className="min-w-0 flex-1">
        <b>{member.name}</b>{' '}
        <Badge tone={member.pin === 'verified' ? 'ok' : 'warn'}>{t(`contacts.pin.${member.pin}`)}</Badge>
        {via.length > 0 && <div className="text-xs text-muted">{t('sharing.via', { groups: via.join(', ') })}</div>}
      </div>
      {member.pin !== 'verified' && (
        <Button size="sm" aria-label={t('sharing.compare.label', { name: member.name })} onClick={onCompare}>
          {t('sharing.compare')}
        </Button>
      )}
      <Badge>
        {t(`sharing.role.${member.role}`)}
        {member.until !== null && ` ${t('sharing.until', { date: dateTime(member.until) })}`}
      </Badge>
      {onRemove !== null && (
        <Button size="sm" variant="danger" aria-label={t('sharing.remove.label', { name: member.name })} onClick={onRemove}>
          {t('sharing.remove')}
        </Button>
      )}
    </li>
  );
}

/** Grants the vault to a person or a group. An account whose safety number nobody compared is named before (PN-1). */
function AddForm({ sharing, vaultId, access, onCompare, onContact, onStale, onDone }: {
  sharing: SharingBackend;
  vaultId: string;
  access: VaultAccess;
  onCompare: (accountId: string) => void;
  onContact: () => void;
  /** Somebody else changed the access or the group: what is shown is out of date. */
  onStale: () => void;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const id = useId();
  // "p:<account>" or "g:<org>/<group>": whoever founds a group chooses its id, which may equal an account's.
  const [who, setWho] = useState('');
  const [role, setRole] = useState<VaultRole>('read');
  const [problem, setProblem] = useState<'sharing.add.refused' | 'error.key-changed' | null>(null);
  const [busy, setBusy] = useState(false);
  const groups = access.groups.filter((g) => g.holding.length < g.people.length);
  const person: VaultPerson | undefined = access.candidates.find((c) => personKey(c) === who);
  const group = groups.find((g) => groupKey(g) === who);
  const adding = person === undefined ? (group?.people.filter((p) => !group.holding.includes(p.accountId)) ?? []) : [person];
  const unverified = adding.filter((p) => p.pin !== 'verified');
  const name = person?.name ?? (group === undefined ? '' : t('sharing.group', { group: group.name }));

  if (access.candidates.length === 0 && groups.length === 0) {
    return (
      <div className="flex flex-col gap-3 px-[18px] py-4 text-sm">
        <p className="m-0">{t('sharing.add.nobody')}</p>
        <div className="flex justify-end">
          <Button variant="primary" onClick={onContact}>
            {t('contacts.add')}
          </Button>
        </div>
      </div>
    );
  }
  return (
    <form
      noValidate
      className="flex flex-col gap-3 overflow-y-auto px-[18px] py-4 text-sm"
      onSubmit={(event) => {
        event.preventDefault();
        const run =
          group === undefined
            ? person && sharing.share(vaultId, person.accountId, role)
            : sharing.shareWithGroup(vaultId, group.orgId, group.groupId, group.people.map((p) => p.accountId), role);
        setBusy(run !== undefined);
        run?.then(
          () => {
            notify(t('sharing.add.done', { name, vault: access.name }));
            onDone();
          },
          (error: unknown) => {
            setBusy(false);
            const code = errorCode(error);
            if (code === 'invalid' || code === 'key-changed') {
              setProblem(code === 'invalid' ? 'sharing.add.refused' : 'error.key-changed');
              return;
            }
            fail(error);
            if (code === 'changed') {
              onStale();
            }
          },
        );
      }}
    >
      <div className="flex flex-col gap-1">
        <Label htmlFor={`${id}-who`}>{t('sharing.add.who')}</Label>
        <Select
          id={`${id}-who`}
          value={who}
          onChange={(event) => {
            setWho(event.target.value);
            setProblem(null);
          }}
        >
          <option value="">{t('sharing.add.choose')}</option>
          {access.candidates.length > 0 && (
            <optgroup label={t('sharing.add.people')}>
              {access.candidates.map((c) => (
                <option key={c.accountId} value={personKey(c)}>
                  {c.name}
                </option>
              ))}
            </optgroup>
          )}
          {groups.length > 0 && (
            <optgroup label={t('sharing.add.groups')}>
              {groups.map((g) => (
                <option key={groupKey(g)} value={groupKey(g)}>
                  {t('sharing.add.group', { group: g.name, org: g.org, count: g.people.length })}
                </option>
              ))}
            </optgroup>
          )}
        </Select>
      </div>
      <div className="flex flex-col gap-1">
        <Label htmlFor={`${id}-role`}>{t('sharing.add.role')}</Label>
        <Select
          id={`${id}-role`}
          value={role}
          aria-describedby={`${id}-role-hint`}
          onChange={(event) => {
            setRole(event.target.value as VaultRole);
          }}
        >
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {t(`sharing.role.${r}`)}
            </option>
          ))}
        </Select>
        <p id={`${id}-role-hint`} className="m-0 text-xs text-muted">
          {t(`sharing.role.${role}.hint`)}
        </p>
      </div>
      {group !== undefined && (
        <ul aria-label={name} className="m-0 flex max-h-44 list-none flex-col gap-1 overflow-y-auto rounded-lg border border-line px-3 py-2">
          {group.people.map((p) => (
            <li key={p.accountId} className="flex flex-wrap items-center gap-2">
              <b>{p.name}</b> <Badge tone={p.pin === 'verified' ? 'ok' : 'warn'}>{t(`contacts.pin.${p.pin}`)}</Badge>
              {group.holding.includes(p.accountId) && <span className="text-xs text-muted">{t('sharing.add.holds')}</span>}
            </li>
          ))}
        </ul>
      )}
      {unverified.length > 0 && (
        <div className="flex flex-col items-start gap-2 rounded-lg bg-warn-soft px-3 py-2">
          <p className="m-0">{t('sharing.add.unverified', { name: unverified.map((p) => p.name).join(', ') })}</p>
          {unverified.map((p) => (
            <Button
              key={p.accountId}
              size="sm"
              onClick={() => {
                onCompare(p.accountId);
              }}
            >
              {t('sharing.add.compare', { name: p.name })}
            </Button>
          ))}
        </div>
      )}
      {problem !== null && (
        <p role="alert" className="m-0 text-bad">
          {t(problem)}
        </p>
      )}
      <div className="flex justify-end gap-2">
        <Button className="mr-auto" onClick={onContact}>
          {t('contacts.add')}
        </Button>
        <DialogClose asChild>
          <Button>{t('confirm.cancel')}</Button>
        </DialogClose>
        <Button type="submit" variant="primary" disabled={busy || name === ''}>
          {t('sharing.add.submit')}
        </Button>
      </div>
    </form>
  );
}

/** The items a removed account could read: what it saw stays known (spec/05 §9). */
function RemovedDialog({ removed, onClose }: { removed: { name: string; items: ExposedItem[] } | null; onClose: () => void }) {
  const { t, tp } = useI18n();
  const name = { name: removed?.name ?? '' };
  const count = removed?.items.length ?? 0;
  return (
    <Dialog open={removed !== null} onOpenChange={onClose}>
      {removed !== null && (
        <DialogContent
          title={t('sharing.removed.title', name)}
          description={count === 0 ? t('sharing.removed.none', name) : tp('sharing.removed.body', count, name)}
          className="w-[min(460px,calc(100vw-32px))]"
        >
          {count > 0 && (
            <ul className="m-0 flex list-disc flex-col gap-1 overflow-y-auto py-3 pr-[18px] pl-9 text-sm">
              {removed.items.map((item, i) => (
                <li key={i}>
                  {item.title}
                  {item.type === 'ssh-key' && (
                    <span className="block text-xs text-muted">
                      {item.line === '' ? t('sharing.removed.ssh.unreadable') : t('sharing.removed.ssh', { type: item.keyType, fingerprint: item.fingerprint })}
                    </span>
                  )}
                  {item.line !== '' && <code className="block break-all text-xs select-all">{item.line}</code>}
                </li>
              ))}
            </ul>
          )}
          <div className="flex justify-end px-[18px] py-3">
            <DialogClose asChild>
              <Button variant="primary">{t('sharing.removed.close')}</Button>
            </DialogClose>
          </div>
        </DialogContent>
      )}
    </Dialog>
  );
}

/** The server's access records of the vault, loaded when the user asks for them. */
function Reads({ sharing, vaultId }: { sharing: SharingBackend; vaultId: string }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  return (
    <div className="flex flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3">
      <div className="flex items-center gap-3">
        <div className="flex-1">
          <h3 className="m-0 text-sm font-semibold">{t('sharing.reads')}</h3>
          <p className="m-0 text-xs text-muted">{t('sharing.reads.hint')}</p>
        </div>
        {!open && (
          <Button
            onClick={() => {
              setOpen(true);
            }}
          >
            {t('sharing.reads.show')}
          </Button>
        )}
      </div>
      {open && <ReadList load={() => sharing.getReads(vaultId)} />}
    </div>
  );
}

/** Titles named per line; a sync reads every new item at once. */
const TITLES = 5;

function ReadList({ load: read }: { load: () => Promise<VaultRead[]> }) {
  const { t, tp, dateTime } = useI18n();
  const [load] = useState(() => read);
  const { state, reload } = useAsync(load);
  if (state.status !== 'ok') {
    return state.status === 'loading' ? <LoadingState /> : <ErrorState code={state.code} onRetry={reload} />;
  }
  if (state.data.length === 0) {
    return <p className="m-0 text-muted">{t('sharing.reads.empty')}</p>;
  }
  const what = (r: VaultRead) =>
    ({
      item: r.title,
      'attachment-chunk': t('sharing.reads.file'),
      'vault-envelope': t('sharing.reads.keys'),
      'machine-envelope': t('sharing.reads.keys'),
      unknown: t('sharing.reads.unknown'),
    })[r.kind];
  const lines: { who: string; at: string; what: Set<string> }[] = [];
  for (const r of state.data) {
    const who = r.machine ? t('sharing.reads.machine', { id: r.who }) : r.who;
    const at = dateTime(r.at);
    const last = lines.at(-1);
    if (last?.who === who && last.at === at) {
      last.what.add(what(r));
    } else {
      lines.push({ who, at, what: new Set([what(r)]) });
    }
  }
  return (
    <ul className="m-0 flex list-none flex-col gap-1 border-t border-line p-0 pt-2">
      {lines.map((line, i) => (
        <li key={i}>
          <span className="text-muted">{line.at}</span> <b>{line.who}</b>: {[...line.what].slice(0, TITLES).join(', ')}
          {line.what.size > TITLES && ` ${tp('sharing.reads.more', line.what.size - TITLES)}`}
        </li>
      ))}
    </ul>
  );
}
