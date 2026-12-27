import { useCallback, useState, type ReactNode } from 'react';
import type { AccountForkView, ForkChange, ForkFact, ForksBackend, LogChange, LogForkView, ReuploadResult } from '../backend/forks-types';
import type { WaitingChange } from '../backend/sharing-types';
import type { SecurityAlert } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { FormDialog, TextField } from '../components/formdialog';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { useI18n, type I18n, type MessageKey } from '../i18n';
import { changeText, counted } from '../lib/changes';
import { settingName, settingValue } from '../lib/policy';
import { useAsync } from '../lib/useAsync';

const FORK_KINDS = ['account-fork', 'log-fork', 'server-behind'] as const;
type ForkKind = (typeof FORK_KINDS)[number];

/** The kind of an alert about a server that shows something else than this device knows, null for others. */
export function forkKind(alert: SecurityAlert): ForkKind | null {
  return FORK_KINDS.find((k) => k === alert.kind) ?? null;
}

/** The way out of such an alert: compare both versions and decide, or upload what the server lost (spec/03 FR-4…FR-8, spec/28 W-B). */
export function ForkAction({ forks, alert, kind, title, onDone }: {
  forks: ForksBackend;
  alert: SecurityAlert;
  kind: ForkKind;
  /** The title of the alert, for the name of the button. */
  title: string;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const label = t(kind === 'server-behind' ? 'reupload.open' : 'forks.compare');
  const close = () => {
    setOpen(false);
    onDone(); // also without a decision: the server may show something else by now
  };
  const dialogs = {
    'account-fork': <AccountForkDialog forks={forks} onClose={close} />,
    'log-fork': <LogForkDialog forks={forks} alertId={alert.id} name={alert.vault ?? alert.name} onClose={close} />,
    'server-behind': <ReuploadDialog forks={forks} onClose={close} />,
  };
  return (
    <>
      <Button
        size="sm"
        aria-label={`${label} ${title}`}
        onClick={() => {
          setOpen(true);
        }}
      >
        {label}
      </Button>
      {open && dialogs[kind]}
    </>
  );
}

/** A dialog about something that is loaded first. */
function CompareDialog<T>({ title, description, load, onClose, children }: {
  title: string;
  description: string;
  load: () => Promise<T>;
  onClose: () => void;
  children: (view: T, reload: () => void) => ReactNode;
}) {
  const { t } = useI18n();
  const { state, reload } = useAsync(load);
  return (
    <Dialog open onOpenChange={onClose}>
      <DialogContent title={title} description={description} className="w-[min(560px,calc(100vw-32px))]">
        <div className="flex flex-col gap-3 overflow-y-auto px-[18px] py-4 text-sm">
          {state.status === 'loading' && <LoadingState />}
          {state.status === 'error' &&
            (state.code === 'not-found' ? <p className="m-0">{t('forks.gone')}</p> : <ErrorState code={state.code} onRetry={reload} />)}
          {state.status === 'ok' && children(state.data, reload)}
        </div>
      </DialogContent>
    </Dialog>
  );
}

function Changes({ title, lines }: { title: string; lines: readonly string[] }) {
  return (
    <section aria-label={title} className="rounded-lg border border-line px-3 py-2">
      <h3 className="m-0 text-xs font-medium text-muted">{title}</h3>
      <ul className="m-0 max-h-40 list-none overflow-y-auto p-0">
        {lines.map((line, i) => (
          <li key={i} className="break-words">
            {line}
          </li>
        ))}
      </ul>
    </section>
  );
}

/** The decision under a comparison. After a failure the versions are loaded again: they may have changed. */
function Decide({ label, cancel, run, reload, onClose }: {
  label: string;
  cancel: string;
  run: () => Promise<string>;
  reload: () => void;
  onClose: () => void;
}) {
  const notify = useToast();
  const fail = useFailure();
  const [busy, setBusy] = useState(false);
  return (
    <div className="flex justify-end gap-2">
      <DialogClose asChild>
        <Button>{cancel}</Button>
      </DialogClose>
      <Button
        variant="danger"
        disabled={busy}
        onClick={() => {
          setBusy(true);
          run().then(
            (text) => {
              notify(text);
              onClose();
            },
            (error: unknown) => {
              setBusy(false);
              fail(error);
              reload();
            },
          );
        }}
      >
        {label}
      </Button>
    </div>
  );
}

function AccountForkDialog({ forks, onClose }: { forks: ForksBackend; onClose: () => void }) {
  const i18n = useI18n();
  const { t, dateTime } = i18n;
  const load = useCallback(() => forks.getAccountFork(), [forks]);
  const [resolving, setResolving] = useState<AccountForkView | null>(null);
  if (resolving !== null) {
    return <ResolveDialog forks={forks} view={resolving} onClose={onClose} />;
  }
  const lines = (changes: ForkChange[]) =>
    changes.length === 0
      ? [t('forks.none')]
      : counted(changes.map((c) => t('forks.signed', { change: changeText(c, i18n), signers: c.signers })), i18n);
  return (
    <CompareDialog title={t('forks.account.title')} description={t('alerts.account-fork.body')} load={load} onClose={onClose}>
      {(view, reload) => (
        <>
          {view.since !== null && <p className="m-0">{t('forks.account.since', { date: dateTime(view.since) })}</p>}
          <Changes title={t('forks.account.own')} lines={lines(view.own)} />
          <Changes title={t('forks.account.served')} lines={lines(view.served)} />
          <p className="m-0">
            {t(view.resolved ? 'forks.account.accept.body' : view.resolvable ? 'forks.account.resolve.hint' : 'forks.account.waits')}
          </p>
          {view.resolved && (
            <Decide
              label={t('forks.account.accept')}
              cancel={t('forks.account.decline')}
              run={() => forks.acceptAccountFork().then(() => t('forks.account.accepted'))}
              reload={reload}
              onClose={onClose}
            />
          )}
          {!view.resolved && (
            <div className="flex justify-end gap-2">
              <DialogClose asChild>
                <Button>{t('forks.later')}</Button>
              </DialogClose>
              {view.resolvable && (
                <Button
                  variant="primary"
                  onClick={() => {
                    setResolving(view);
                  }}
                >
                  {t('forks.account.resolve.more')}
                </Button>
              )}
            </div>
          )}
        </>
      )}
    </CompareDialog>
  );
}

/** Cleans up the server's version of the account with a recovery code (spec/03 FR-4, spec/05 §5). */
function ResolveDialog({ forks, view, onClose }: { forks: ForksBackend; view: AccountForkView; onClose: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const [code, setCode] = useState('');
  const [remove, setRemove] = useState(() => view.signers.map((s) => s.id));
  return (
    <FormDialog
      title={t('forks.resolve.title')}
      description={t('forks.resolve.body')}
      submit={t('forks.resolve.submit')}
      danger
      ready={code.trim() !== ''}
      send={() =>
        forks.resolveAccountFork(code.trim(), remove).then(() => {
          notify(t('forks.resolve.done'));
          onClose();
        })
      }
      explain={(c) => (c === 'invalid' ? t('forks.resolve.wrong') : null)}
      onClose={onClose}
    >
      {view.signers.map((s) => (
        <label key={s.id} className="flex items-start gap-2">
          <input
            type="checkbox"
            className="mt-1"
            checked={remove.includes(s.id)}
            onChange={(event) => {
              setRemove(event.target.checked ? [...remove, s.id] : remove.filter((id) => id !== s.id));
            }}
          />
          <span>
            {t('forks.resolve.remove', { kind: t(`confirm.kind.${s.kind}` as MessageKey), name: s.name })}
            <span className="block text-xs text-muted">{t('forks.resolve.remove.hint')}</span>
          </span>
        </label>
      ))}
      <TextField label={t('forks.resolve.code')} value={code} onChange={setCode} type="password" mono />
    </FormDialog>
  );
}

const ENTRY_TYPES = [
  'grant', 'set-role', 'revoke', 'rotate', 'anchor', 'breakglass', 'end-breakglass', 'resolve-fork', 'add-member',
  'remove-member', 'set-group', 'delete-group', 'set-threshold', 'set-policy', 'set-ca',
] as const;

function entryText(type: string, subject: string, { t }: I18n): string {
  return t(`forks.entry.${ENTRY_TYPES.find((e) => e === type) ?? 'other'}`, { type, subject });
}

const ROLES = ['read', 'write', 'admin'] as const;
const ORG_ROLES = ['member', 'admin', 'owner'] as const;

/** A difference in rights as text; `lost` ones name no role that is left. */
function factText(fact: ForkFact, view: LogForkView, lost: boolean, i18n: I18n): string {
  const { t } = i18n;
  const { name, detail } = fact;
  switch (fact.kind) {
    case 'role': {
      if (detail === '') {
        return t(lost ? 'forks.fact.role.reduced' : 'forks.fact.role.none', { name });
      }
      const org = view.kind === 'org';
      const role = org ? t(`admin.role.${ORG_ROLES.find((r) => r === detail) ?? 'member'}`) : t(`sharing.role.${ROLES.find((r) => r === detail) ?? 'read'}`);
      return t('forks.fact.role.left', { name, role });
    }
    case 'group':
    case 'manager':
      return t(`forks.fact.${fact.kind}.${lost ? 'lost' : name === '' ? 'empty' : 'left'}`, { name, group: detail });
    case 'policy': {
      const setting = settingName(t, { key: detail, known: true, old: null, new: null, changed: true });
      return lost ? t('forks.fact.policy', { setting }) : t('forks.fact.policy.value', { setting, value: settingValue(t, detail, name) });
    }
    case 'underquorum':
      return t('forks.fact.underquorum', { name, change: entryText(detail, '', i18n) });
    default:
      return t(`forks.fact.${fact.kind}`, { name, count: detail });
  }
}

/** How many changes of each account, in the order of the first ones. */
function byAccount(changes: readonly WaitingChange[]): [string, number][] {
  const counts = new Map<string, number>();
  for (const c of changes) {
    counts.set(c.account, (counts.get(c.account) ?? 0) + 1);
  }
  return [...counts];
}

function LogForkDialog({ forks, alertId, name, onClose }: { forks: ForksBackend; alertId: string; name: string; onClose: () => void }) {
  const i18n = useI18n();
  const { t, tp, dateTime } = i18n;
  const load = useCallback(() => forks.getLogFork(alertId), [forks, alertId]);
  const line = (c: LogChange) => {
    const params = { change: entryText(c.type, c.subject, i18n), signers: c.signers };
    return c.at === null ? t('forks.signed', params) : t('forks.signed.at', { ...params, at: dateTime(c.at) });
  };
  return (
    <CompareDialog title={t('forks.log.title', { name })} description={t('forks.log.body')} load={load} onClose={onClose}>
      {(view, reload) => {
        // What this device's version restricted: a resolution takes it over, and the version of an admin who resolved has it.
        const restricts = (f: ForkFact) => f.kind !== 'only-own' && f.kind !== 'underquorum';
        const decided = view.resolved || view.resolvable;
        const lost = view.lost.filter((f) => !decided || !restricts(f));
        const kept = view.resolved ? view.lost.filter(restricts) : [];
        const proposes = !view.resolved && view.threshold > 1;
        const hint = view.resolved ? t('forks.log.accept.hint', { name: view.resolvedBy }) : view.resolvable ? null : t('forks.log.waits');
        return (
          <>
            <p className="m-0">{t('forks.log.heads', { own: view.ownHead, served: view.servedHead })}</p>
            <Changes title={t('forks.log.own')} lines={view.own.map(line)} />
            <Changes title={t('forks.log.served')} lines={[view.served === null ? t('forks.log.ends') : line(view.served)]} />
            {!view.resolved && view.resolvable && view.carried.length > 0 && (
              <Changes title={t(proposes ? 'forks.log.repeat' : 'forks.log.carried')} lines={view.carried.map((f) => factText(f, view, false, i18n))} />
            )}
            {kept.length > 0 && <Changes title={t('forks.log.kept')} lines={kept.map((f) => factText(f, view, true, i18n))} />}
            {lost.length > 0 && <Changes title={t('forks.log.lost')} lines={lost.map((f) => factText(f, view, true, i18n))} />}
            {view.forged.length > 0 && <p className="m-0 text-warn">{tp('forks.log.forged', view.forged.length)}</p>}
            {byAccount(view.readmitted).map(([account, n]) => (
              <p key={account} className="m-0 text-warn">
                {tp('forks.log.readmitted', n, { name: account })}
              </p>
            ))}
            {view.suspect.length > 0 && <p className="m-0">{tp('forks.log.suspect', view.suspect.length)}</p>}
            {view.incomplete && <p className="m-0 text-warn">{t('forks.log.incomplete')}</p>}
            {hint !== null && <p className="m-0">{hint}</p>}
            {decided ? (
              <Decide
                label={t(view.resolved ? 'forks.log.accept' : proposes ? 'forks.log.propose' : 'forks.log.resolve')}
                cancel={t('forks.later')}
                run={() =>
                  view.resolved
                    ? forks.acceptLogFork(alertId).then(() => t('forks.log.accepted'))
                    : forks.resolveLogFork(alertId).then((r) => t(r.appended ? 'forks.log.resolved' : 'forks.log.proposed', { approvals: r.approvals, threshold: r.threshold }))
                }
                reload={reload}
                onClose={onClose}
              />
            ) : (
              <div className="flex justify-end">
                <DialogClose asChild>
                  <Button>{t('forks.later')}</Button>
                </DialogClose>
              </div>
            )}
          </>
        );
      }}
    </CompareDialog>
  );
}

/** Uploads what the server lost with an older backup, after the user's yes (spec/28 RU-5), and says what came of it. */
function ReuploadDialog({ forks, onClose }: { forks: ForksBackend; onClose: () => void }) {
  const { t, tp } = useI18n();
  const [result, setResult] = useState<ReuploadResult | null>(null);
  if (result === null) {
    return (
      <FormDialog title={t('reupload.title')} description={t('reupload.body')} submit={t('reupload.submit')} send={() => forks.reupload().then(setResult)} onClose={onClose}>
        <p className="m-0">{t('reupload.what')}</p>
        <p className="m-0">{t('reupload.limits')}</p>
      </FormDialog>
    );
  }
  const { uploaded, failed, problem } = result;
  return (
    <Dialog open onOpenChange={onClose}>
      <DialogContent title={t('reupload.done.title')} description={tp('reupload.done', uploaded)} className="w-[min(480px,calc(100vw-32px))]">
        <div className="flex flex-col gap-3 overflow-y-auto px-[18px] py-4 text-sm">
          {failed.map((f, i) => (
            <p key={i} className="m-0 text-warn">
              {t('reupload.failed', { name: f.kind === 'account' ? t('reupload.account') : f.name, error: t(`error.${f.code}`) })}
            </p>
          ))}
          <p className="m-0">{t(problem === null ? 'reupload.ok' : problem === 'integrity' ? 'reupload.problem' : `error.${problem}`)}</p>
          <div className="flex justify-end">
            <DialogClose asChild>
              <Button>{t('reupload.close')}</Button>
            </DialogClose>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
