import { useCallback, useState } from 'react';
import type { AccessRequest, ExposedItem, SharingBackend, VaultRole } from '../backend/sharing-types';
import type { SecurityAlert } from '../backend/types';
import { EndField, endTime, NO_END, RoleField, type End } from '../components/accessfields';
import { ErrorState, LoadingState } from '../components/common';
import { useConfirm } from '../components/confirm';
import { Choice, FormDialog, TextField } from '../components/formdialog';
import type { Removed } from '../components/removal';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { useNow } from '../lib/useNow';

const ROLES: readonly VaultRole[] = ['read', 'write'];
/** The longest reason in bytes (spec/15 AR-1). */
const MAX_REASON = 256;

interface ActionsProps {
  sharing: SharingBackend;
  alert: SecurityAlert;
  /** The title of the alert, for the names of the buttons. */
  title: string;
  onDone: () => void;
}

/** The answers to a request for access: no, or yes with a role and an end (spec/15 AR-4, BG-7). */
export function RequestActions({ sharing, alert, request, title, onDone, onRemoved }: ActionsProps & {
  request: AccessRequest;
  onRemoved: (removed: Removed) => void;
}) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [granting, setGranting] = useState(false);
  const { ask, dialog } = useConfirm();
  const emergency = alert.kind === 'breakglass-request' && !request.unmatched;
  const kind = emergency ? 'object' : 'deny';
  const name = alert.name;
  const refuse = () => {
    ask({
      title: t(`access.${kind}.title`, { name }),
      body: t(`access.${kind}.body`, { name }),
      confirm: t(`access.${kind}`),
      onConfirm: () => {
        const run: Promise<ExposedItem[]> = emergency
          ? sharing.endEmergencyAccess(request.vaultId, request.accountId)
          : sharing.denyRequest(request.vaultId, request.requestId).then(() => []);
        run.then((items) => {
          if (items.length > 0) {
            onRemoved({ name, items }); // it was in already
          } else {
            notify(t(`access.${kind}.done`, { name }));
          }
        }, fail).finally(onDone);
      },
    });
  };
  const grant = t(emergency ? 'access.grant.now' : 'access.grant');
  return (
    <>
      <Button size="sm" variant="danger" aria-label={`${t(`access.${kind}`)} ${title}`} onClick={refuse}>
        {t(`access.${kind}.more`)}
      </Button>
      {!request.unmatched && (
        <Button
          size="sm"
          aria-label={`${grant} ${title}`}
          onClick={() => {
            setGranting(true);
          }}
        >
          {grant}
        </Button>
      )}
      {granting && (
        <GrantDialog
          sharing={sharing}
          alert={alert}
          request={request}
          onClose={() => {
            setGranting(false);
            onDone(); // after a failure, too: the request may be gone
          }}
        />
      )}
      {dialog}
    </>
  );
}

function GrantDialog({ sharing, alert, request, onClose }: {
  sharing: SharingBackend;
  alert: SecurityAlert;
  request: AccessRequest;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const notify = useToast();
  const now = useNow();
  const asked = request.until !== null && Date.parse(request.until) > now ? request.until : null;
  const [role, setRole] = useState(request.role);
  const [end, setEnd] = useState<End>({ ...NO_END, kind: asked !== null ? 'asked' : request.until === null ? 'none' : '1' });
  const params = { name: alert.name, vault: alert.vault ?? '' };
  const until = endTime(end, asked, now);
  return (
    <FormDialog
      title={t('access.grant.title', params)}
      description={t('access.grant.body', params)}
      submit={t('access.grant.submit')}
      ready={until !== null}
      send={() =>
        sharing
          .grantRequest(request.vaultId, request.requestId, request.hash, role, until ?? '')
          .then(() => {
            notify(t('sharing.add.done', params));
            onClose();
          })
      }
      explain={(code) => (code === 'changed' ? t('access.grant.changed') : null)}
      onClose={onClose}
    >
      <RoleField roles={ROLES} value={role} onChange={setRole} />
      <EndField value={end} asked={asked} onChange={setEnd} />
    </FormDialog>
  );
}

/** Releases a vault that stands still (spec/03 AN-4): what the release accepts is shown before. */
export function ReleaseAction({ sharing, alert, title, onDone }: ActionsProps) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        size="sm"
        aria-label={`${t('access.release')} ${title}`}
        onClick={() => {
          setOpen(true);
        }}
      >
        {t('access.release')}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        {open && (
          <DialogContent
            title={t('access.release.title', { vault: alert.vault ?? '' })}
            description={t('access.release.body')}
            className="w-[min(480px,calc(100vw-32px))]"
          >
            <Release
              sharing={sharing}
              alertId={alert.id}
              onDone={() => {
                setOpen(false);
                onDone();
              }}
            />
          </DialogContent>
        )}
      </Dialog>
    </>
  );
}

function Release({ sharing, alertId, onDone }: { sharing: SharingBackend; alertId: string; onDone: () => void }) {
  const { t, tp } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => sharing.getVaultRelease(alertId), [sharing, alertId]);
  const { state, reload } = useAsync(load);
  if (state.status !== 'ok') {
    return state.status === 'loading' ? <LoadingState /> : <ErrorState code={state.code} onRetry={reload} />;
  }
  const { accounts, entries, changes, allowed, new: unseen } = state.data;
  return (
    <div className="flex flex-col gap-3 overflow-y-auto px-[18px] py-4 text-sm">
      <ul className="m-0 max-h-60 list-none overflow-y-auto rounded-lg border border-line px-3 py-2">
        {entries.map((e) => (
          <li key={`e${String(e.seq)}`}>{t('access.release.entry', e)}</li>
        ))}
        {changes.map((c) => (
          <li key={`c${String(c.seq)}`}>{t('access.release.change', { ...c })}</li>
        ))}
      </ul>
      {unseen > 0 && <p className="m-0">{tp('access.release.new', unseen)}</p>}
      <p className="m-0">{t(allowed ? 'access.release.ask' : 'access.release.admin', { names: accounts.join(', ') })}</p>
      <div className="flex justify-end gap-2">
        <DialogClose asChild>
          <Button>{t('confirm.cancel')}</Button>
        </DialogClose>
        <Button
          variant="danger"
          disabled={!allowed || busy}
          onClick={() => {
            setBusy(true);
            sharing.releaseVault(alertId).then(
              () => {
                notify(t('access.release.done'));
                onDone();
              },
              (error: unknown) => {
                setBusy(false);
                fail(error);
                reload(); // something came after what was shown
              },
            );
          }}
        >
          {t('access.release.confirm')}
        </Button>
      </div>
    </div>
  );
}

/** Asks for access to a vault that the account knows only by its id (spec/15 AR-2, BG-3). */
export function RequestAccessDialog({ sharing, onClose }: { sharing: SharingBackend; onClose: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const [vault, setVault] = useState('');
  const [emergency, setEmergency] = useState(false);
  const [role, setRole] = useState<VaultRole>('read');
  const [end, setEnd] = useState<End>({ ...NO_END, kind: '7' });
  const now = useNow();
  const [reason, setReason] = useState('');
  const until = emergency ? '' : endTime(end, null, now);
  const long = new TextEncoder().encode(reason.trim().normalize()).length > MAX_REASON;
  return (
    <FormDialog
      title={t('access.request')}
      description={t('access.request.body')}
      submit={t('access.request.submit')}
      ready={vault.trim() !== '' && until !== null && !long}
      send={() =>
        sharing.requestAccess(vault.trim(), role, until ?? '', reason.trim(), emergency).then(() => {
          notify(t(emergency ? 'access.request.emergency.done' : 'access.request.done'));
          onClose();
        })
      }
      explain={(code) => (code === 'invalid' || code === 'not-found' ? t('access.request.refused') : null)}
      onClose={onClose}
    >
      <TextField label={t('access.id')} value={vault} onChange={setVault} mono />
      <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
        <legend className="p-0 text-xs font-medium text-muted">{t('access.request.how')}</legend>
        <Choice
          name="request-mode"
          checked={!emergency}
          title={t('access.request.normal')}
          hint={t('access.request.normal.hint')}
          onChoose={() => {
            setEmergency(false);
          }}
        />
        <Choice
          name="request-mode"
          checked={emergency}
          title={t('access.request.emergency')}
          hint={t('access.request.emergency.hint')}
          onChoose={() => {
            setEmergency(true);
          }}
        />
      </fieldset>
      <RoleField roles={ROLES} value={role} onChange={setRole} />
      {!emergency && <EndField value={end} onChange={setEnd} />}
      <TextField label={t('access.request.reason')} value={reason} onChange={setReason} />
      {long && (
        <p role="alert" className="m-0 text-xs text-bad">
          {t('access.request.reason.long')}
        </p>
      )}
      <OwnRequests sharing={sharing} />
    </FormDialog>
  );
}

/** What the account asked for already; without any, or while the server does not say, there is nothing to see. */
function OwnRequests({ sharing }: { sharing: SharingBackend }) {
  const { t, dateTime } = useI18n();
  const load = useCallback(() => sharing.getOwnRequests(), [sharing]);
  const { state } = useAsync(load);
  if (state.status !== 'ok' || state.data.length === 0) {
    return null;
  }
  return (
    <section aria-label={t('access.request.own')} className="flex flex-col gap-1">
      <h3 className="m-0 text-xs font-medium text-muted">{t('access.request.own')}</h3>
      <ul className="m-0 flex list-none flex-col gap-1 rounded-lg border border-line px-3 py-2">
        {state.data.map((r) => (
          <li key={`${r.vaultId}${String(r.emergency)}`} className="flex flex-wrap items-center gap-2">
            <code className="text-xs">{r.vaultId.slice(0, 8)}</code>
            <Badge>{t(`sharing.role.${r.role}`)}</Badge>
            {r.emergency && <Badge tone="warn">{t('access.request.emergency')}</Badge>}
            <span className="text-xs text-muted">
              {r.until !== null && t('sharing.until', { date: dateTime(r.until) })} {r.reason}
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}
