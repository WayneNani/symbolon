import { useCallback, useState, type ReactNode } from 'react';
import { useBackend } from '../backend/context';
import type { TransparencyBackend, TransparencyView } from '../backend/transparency-types';
import {
  errorCode,
  type AlertSeverity,
  type BackendErrorCode,
  type BrokenReason,
  type SecurityAlert,
} from '../backend/types';
import { EmptyState, ErrorState, LoadingState } from '../components/common';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
import { Icon } from '../components/icons';
import { RemovedDialog, type Removed } from '../components/removal';
import { useFailure, useToast } from '../components/toast';
import { Badge, type Tone } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { useI18n, type I18n, type MessageKey } from '../i18n';
import { changeText, counted } from '../lib/changes';
import { cn } from '../lib/cn';
import { useAsync } from '../lib/useAsync';
import { useNow } from '../lib/useNow';
import { ReleaseAction, RequestActions } from './AccessRequests';
import { ForkAction, forkKind } from './Forks';

const severityTone: Record<AlertSeverity, Tone> = { alarm: 'bad', warning: 'warn', info: 'neutral' };

/**
 * The notification area (OI-75, OI-203, OI-151): what the CLI prints as notices on every run. Conditions (a
 * transparency alarm, stale witnesses, unseen devices, open requests) stay until their cause ends; the only way to
 * resolve the transparency alarm is the acceptance of spec/20 TL-7 after the evidence was shown, and the backend keeps
 * the alarm when its new scan finds one. A sign-in at the server that the account log does not list (05 RV-8) is ended
 * and an emergency request (12 EA-21) vetoed after a question. Account changes and this device's follow-ups are acknowledged one by one.
 */
export function AlertsView({ onChanged }: { onChanged: () => void }) {
  const { t } = useI18n();
  const backend = useBackend();
  const load = useCallback(() => backend.getAlerts(), [backend]);
  const { state, reload } = useAsync(load);
  const [removed, setRemoved] = useState<Removed | null>(null); // here, for the alert itself is gone by then
  const changed = () => {
    reload();
    onChanged();
  };
  return (
    <section aria-labelledby="alerts-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <div>
        <h2 id="alerts-heading" className="m-0 text-xl font-semibold">
          {t('alerts.title')}
        </h2>
        <p className="m-0 text-sm text-muted">{t('alerts.hint')}</p>
      </div>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && state.data.length === 0 && <EmptyState icon="shield" title={t('alerts.empty')} body="" />}
      {state.status === 'ok' && state.data.length > 0 && (
        <ul aria-label={t('alerts.title')} className="m-0 flex list-none flex-col gap-2.5 p-0">
          {state.data.map((alert) => (
            <AlertCard key={alert.id} alert={alert} onResolved={changed} onRemoved={setRemoved} />
          ))}
        </ul>
      )}
      <RemovedDialog
        removed={removed}
        onClose={() => {
          setRemoved(null);
        }}
      />
    </section>
  );
}

/** The title and the text of an alert. */
function describe(alert: SecurityAlert, i18n: I18n, now: number): { title: string; body: string[] } {
  const { t, tp, relative } = i18n;
  const until = alert.until === null ? '' : relative(alert.until, now);
  const params = { name: alert.name, vault: alert.vault ?? '', reason: alert.detail, until };
  switch (alert.kind) {
    case 'transparency-alarm':
      return {
        title: t('alerts.transparency-alarm.title'),
        body: [
          t(`transparency.kind.${alert.detail}` as MessageKey),
          ...(alert.name === '' ? [] : [t('alerts.transparency-alarm.account', { account: alert.name })]),
          t('alerts.transparency-alarm.gate'),
        ],
      };
    case 'transparency-conflicts':
      return { title: t('alerts.transparency-conflicts.title'), body: [tp('alerts.transparency-conflicts.body', Number(alert.detail))] };
    case 'account-change':
      return { title: t('alerts.account-change.title', params), body: [...counted(alert.changes.map((c) => changeText(c, i18n)), i18n), t('alerts.account-change.body')] };
    case 'breakglass-request':
      return {
        title: t('alerts.breakglass-request.title', params),
        body: [wish(alert, i18n), t(alert.request?.unmatched === true ? 'alerts.breakglass-request.unmatched' : 'alerts.breakglass-request.body', params)],
      };
    case 'access-request':
      return { title: t('alerts.access-request.title', params), body: [wish(alert, i18n)] };
    case 'registration-recent':
    case 'registration-unknown':
    case 'registration-removed':
    case 'registration-changed':
      return {
        title: t(`alerts.${alert.kind}.title`, { ...params, what: signInKind(alert.detail, i18n) }),
        body: [t(`alerts.${alert.kind}.body`)],
      };
    case 'registration-check-failed':
    case 'emergency-check-failed':
      return {
        title: t(`alerts.${alert.kind}.title`),
        body: [t(`alerts.${alert.kind}.body`, { error: t(`error.${alert.detail as BackendErrorCode}`) })],
      };
    case 'emergency-request':
      return {
        title: t('alerts.emergency-request.title', params),
        body: [
          t(alert.detail === 'unverified' ? 'alerts.emergency-request.unverified' : 'alerts.emergency-request.body', params),
          ...(alert.decision === null ? [t('alerts.emergency-request.readonly')] : []),
        ],
      };
    case 'emergency-trustee':
      return {
        title: t('alerts.emergency-trustee.title', { name: alert.name, owner: alert.detail }),
        body: [t('alerts.emergency-trustee.body', params)],
      };
    case 'emergency-more':
      return {
        title: tp(alert.name === 'own' ? 'alerts.emergency-more.title.own' : 'alerts.emergency-more.title.trustee', Number(alert.detail)),
        body: [t('alerts.emergency-more.body')],
      };
    case 'emergency-unverified':
      return { title: tp('alerts.emergency-unverified.title', Number(alert.detail)), body: [t('alerts.emergency-unverified.body')] };
    case 'access-check-failed':
      return {
        title: t('alerts.access-check-failed.title', params),
        body: [t('alerts.access-check-failed.body', { error: t(`error.${alert.detail as BackendErrorCode}`) })],
      };
    case 'log-fork':
      return { title: t('alerts.log-fork.title', { name: alert.vault ?? alert.name }), body: [t('alerts.log-fork.body')] };
    case 'vault-contradiction':
      return { title: t('alerts.vault-contradiction.title', params), body: contradiction(alert, i18n) };
    case 'broken-chain':
      return {
        title: t('alerts.broken-chain.title', params),
        body: [
          t(`broken.reason.${alert.detail as BrokenReason}`),
          t('alerts.broken-chain.body'),
          ...(alert.decision === null ? [] : [t('alerts.broken-chain.owed')]),
        ],
      };
    default:
      return { title: t(`alerts.${alert.kind}.title`, params), body: [t(`alerts.${alert.kind}.body`, params)] };
  }
}

/** What a request asks for, and why. */
function wish({ request, detail }: SecurityAlert, { t, dateTime }: I18n): string {
  const reason = detail === '' ? t('access.reason.none') : t('access.reason', { reason: detail });
  if (request === null) {
    return reason;
  }
  const until = request.until === null ? t('access.end.none') : t('sharing.until', { date: dateTime(request.until) });
  return `${t(`sharing.role.${request.role}`)}${request.unmatched ? '' : `, ${until}`}. ${reason}`;
}

/** What contradicts what in a stopped vault, which items are in doubt and the way out (04 HD-11). */
function contradiction(alert: SecurityAlert, { t }: I18n): string[] {
  const head = (label: string | null) => (label === null || label === '' ? t('alerts.vault-contradiction.none') : label);
  const heads = t('alerts.vault-contradiction.heads', { name: alert.name, own: head(alert.own), named: head(alert.named) });
  const release = t('alerts.vault-contradiction.release');
  const way = t('alerts.vault-contradiction.way');
  switch (alert.detail) {
    case 'short':
      return [t('alerts.vault-contradiction.short'), heads, release];
    case 'some': {
      const entries = alert.entries.map((title) => `„${title}“`).join(', ');
      return [t('alerts.vault-contradiction.cause'), t('alerts.vault-contradiction.some', { entries }), heads, release, way];
    }
    case 'none':
      return [t('alerts.vault-contradiction.cause'), t('alerts.vault-contradiction.nothing'), heads, release, way];
    default:
      return [t('alerts.vault-contradiction.cause'), t('alerts.vault-contradiction.unknown'), heads, release, way];
  }
}

const SIGN_IN_KINDS = ['device', 'passkey', 'recovery', 'emergency', 'credential'] as const;

/** What a sign-in at the server is; a kind this client does not know is "Schlüssel". */
function signInKind(detail: string, { t }: I18n): string {
  const kind = SIGN_IN_KINDS.find((k) => k === detail);
  return t(`alerts.registration.kind.${kind ?? 'other'}`);
}

/** The question before a decision that changes something at the server ("end", "veto"). */
function question(alert: SecurityAlert, i18n: I18n): Omit<ConfirmRequest, 'onConfirm'> {
  const { t } = i18n;
  if (alert.decision === 'veto') {
    return { title: t('alerts.veto.title'), body: t('alerts.veto.body'), confirm: t('alerts.veto.confirm') };
  }
  const params = { what: signInKind(alert.detail, i18n), name: alert.name };
  return { title: t('alerts.end.title', params), body: t('alerts.end.body'), confirm: t('alerts.end.confirm') };
}

interface CardProps {
  alert: SecurityAlert;
  onResolved: () => void;
  onRemoved: (removed: Removed) => void;
}

function AlertCard({ alert, onResolved, onRemoved }: CardProps) {
  const i18n = useI18n();
  const { t, relative } = i18n;
  const backend = useBackend();
  const notify = useToast();
  const fail = useFailure();
  const now = useNow();
  const [reviewing, setReviewing] = useState(false);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const { title, body } = describe(alert, i18n, now);
  const headingId = `alert-${alert.id}`;
  const acknowledge = () => {
    backend.resolveAlert(alert.id, 'acknowledge').then(() => {
      notify(t('alerts.acknowledged'));
      onResolved();
    }, fail);
  };
  const resolve = (decision: 'end' | 'veto' | 'complete') => {
    setAsking(false);
    setBusy(true);
    backend
      .resolveAlert(alert.id, decision)
      .then(() => {
        notify(t(`alerts.${decision}.done`));
      }, fail)
      .finally(() => {
        setBusy(false);
        onResolved(); // also after a failure: a veto that the server refused has removed the emergency access all the same
      });
  };
  const { sharing, forks } = backend;
  const fork = forkKind(alert);
  const serverDecision = alert.decision === 'end' || alert.decision === 'veto' ? alert.decision : null;
  return (
    <li
      aria-labelledby={headingId}
      className={cn('flex flex-col gap-1.5 rounded-xl border px-4 py-3', alert.severity === 'alarm' ? 'border-bad bg-bad-soft' : 'border-line bg-panel')}
    >
      <div className="flex flex-wrap items-center gap-2">
        {alert.severity === 'alarm' && <Icon name="alert" className="text-bad" />}
        <Badge tone={severityTone[alert.severity]}>{t(`alerts.severity.${alert.severity}`)}</Badge>
        <h3 id={headingId} className="m-0 min-w-0 flex-1 text-sm font-semibold break-words">
          {title}
        </h3>
        {alert.at !== null && <span className="text-xs whitespace-nowrap text-faint">{alert.kind === 'access-request' ? t('alerts.byServer', { when: relative(alert.at, now) }) : relative(alert.at, now)}</span>}
      </div>
      {body.map((line) => (
        <p key={line} className="m-0 text-[13px] break-words">
          {line}
        </p>
      ))}
      <div className="flex flex-wrap items-center gap-2">
        {alert.decision === 'acknowledge' && (
          <Button size="sm" aria-label={t('alerts.acknowledgeLabel', { title })} onClick={acknowledge}>
            {t('alerts.acknowledge')}
          </Button>
        )}
        {alert.decision === 'accept' && (
          <Button
            size="sm"
            variant="danger"
            onClick={() => {
              setReviewing(true);
            }}
          >
            {t('alerts.review')}
          </Button>
        )}
        {serverDecision !== null && (
          <Button
            size="sm"
            variant="danger"
            disabled={busy}
            aria-label={`${t(`alerts.${serverDecision}`)} ${title}`}
            onClick={() => {
              setAsking(true);
            }}
          >
            {t(`alerts.${serverDecision}`)}
          </Button>
        )}
        {alert.decision === 'complete' && (
          <Button
            size="sm"
            disabled={busy}
            aria-label={`${t('alerts.complete')} ${title}`}
            onClick={() => {
              resolve('complete'); // the operation asks itself (BrokenChainDialog)
            }}
          >
            {t('alerts.complete')}
          </Button>
        )}
        {sharing !== undefined && alert.request !== null && (
          <RequestActions sharing={sharing} alert={alert} request={alert.request} title={title} onDone={onResolved} onRemoved={onRemoved} />
        )}
        {sharing !== undefined && alert.kind === 'vault-waits' && <ReleaseAction sharing={sharing} alert={alert} title={title} onDone={onResolved} />}
        {forks !== undefined && fork !== null && <ForkAction forks={forks} alert={alert} kind={fork} title={title} onDone={onResolved} />}
        {alert.decision === null && alert.request === null && alert.kind !== 'vault-waits' && fork === null && <p className="m-0 text-xs text-muted">{t('alerts.condition')}</p>}
      </div>
      <ConfirmDialog
        request={
          asking && serverDecision !== null
            ? {
                ...question(alert, i18n),
                onConfirm: () => {
                  resolve(serverDecision);
                },
              }
            : null
        }
        onCancel={() => {
          setAsking(false);
        }}
      />
      <AcceptAlarmDialog
        alertId={reviewing ? alert.id : null}
        onClose={() => {
          setReviewing(false);
        }}
        onDone={onResolved}
      />
    </li>
  );
}

/**
 * The acceptance of a transparency alarm or of conflicts (spec/20 TL-7): the evidence first, then an explicit check
 * box. "Abbrechen" gets the initial focus. A new scan that finds a contradiction again keeps the alarm (the backend
 * rejects), and the dialog says so.
 */
export function AcceptAlarmDialog({
  alertId,
  onClose,
  onDone,
}: {
  /** The alert to accept; null closes the dialog. */
  alertId: string | null;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useI18n();
  return (
    <Dialog
      open={alertId !== null}
      onOpenChange={(open) => {
        if (!open) {
          onClose();
        }
      }}
    >
      {alertId !== null && (
        <DialogContent title={t('transparency.accept.title')} description={t('transparency.accept.body')}>
          <AcceptBody alertId={alertId} onClose={onClose} onDone={onDone} />
        </DialogContent>
      )}
    </Dialog>
  );
}

function AcceptBody({ alertId, onClose, onDone }: { alertId: string; onClose: () => void; onDone: () => void }) {
  const { t } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const [checked, setChecked] = useState(false);
  const [again, setAgain] = useState<BackendErrorCode | null>(null);
  const accept = () => {
    backend.resolveAlert(alertId, 'accept').then(
      () => {
        notify(t('transparency.accept.done'));
        onClose();
        onDone();
      },
      (error: unknown) => {
        setAgain(errorCode(error));
        onDone();
      },
    );
  };
  return (
    <div className="flex flex-col gap-3 overflow-y-auto px-[18px] py-3">
      {backend.transparency !== undefined && <Evidence />}
      {again !== null && (
        <p role="alert" className="m-0 text-[13px] text-bad">
          {again === 'integrity' ? t('transparency.accept.again') : t(`error.${again}`)}
        </p>
      )}
      <label className="flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-1"
          checked={checked}
          onChange={() => {
            setChecked(!checked);
          }}
        />
        <span>{t('transparency.accept.check')}</span>
      </label>
      <div className="flex justify-end gap-2">
        <DialogClose asChild>
          <Button>{t('confirm.cancel')}</Button>
        </DialogClose>
        <Button variant="danger" disabled={!checked} onClick={accept}>
          {t('transparency.accept.confirm')}
        </Button>
      </div>
    </div>
  );
}

/** The evidence of the transparency view inside the acceptance dialog. */
function Evidence() {
  const { t } = useI18n();
  const transparency = useBackend().transparency as TransparencyBackend;
  const notify = useToast();
  const fail = useFailure();
  const load = useCallback(() => transparency.getTransparency(), [transparency]);
  const { state, reload } = useAsync(load);
  return (
    <section aria-label={t('transparency.accept.evidence')} className="rounded-lg border border-line px-3 py-2 text-[13px]">
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && <TransparencyFacts view={state.data} />}
      {state.status === 'ok' && state.data.alarm?.evidence === true && (
        <Button
          size="sm"
          className="mt-2"
          onClick={() => {
            transparency.saveEvidence().then((saved) => {
              if (saved) {
                notify(t('transparency.evidence.saved'));
              }
            }, fail);
          }}
        >
          {t('transparency.evidence.save')}
        </Button>
      )}
    </section>
  );
}

/** The alarm, the conflicts and the verdict on the own log of a transparency view as text. */
export function TransparencyFacts({ view }: { view: TransparencyView }): ReactNode {
  const { t, tp } = useI18n();
  const open = view.conflicts.filter((c) => !c.acknowledged).length;
  return (
    <>
      {view.alarm !== null && (
        <>
          <p className="m-0 font-semibold text-bad">
            {t('transparency.alarm', { kind: view.alarm.kind, size: view.alarm.size, other: view.alarm.other })}
          </p>
          <p className="m-0">{t(`transparency.kind.${view.alarm.kind}`)}</p>
          {view.alarm.account !== '' && <p className="m-0">{t('transparency.alarm.account', { account: view.alarm.account })}</p>}
        </>
      )}
      {view.conflicts.length > 0 && <p className="m-0">{tp('transparency.conflicts', view.conflicts.length, { open })}</p>}
      <p className="m-0">{t(`transparency.own.${view.own}`)}</p>
    </>
  );
}
