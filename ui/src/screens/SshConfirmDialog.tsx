import { useEffect, useState } from 'react';
import { useBackend } from '../backend/context';
import type { SshAgentBackend, SshConfirmation, SshDecision } from '../backend/ssh-types';
import { Button } from '../components/ui/button';
import { Dialog, DialogContent } from '../components/ui/dialog';
import { useI18n } from '../i18n';

/** The allow buttons stay disabled this long after the dialog opened, so a keystroke meant elsewhere never allows. */
export const ARM_MS = 1000;

/** Mounts the confirmation dialog where the backend has an SSH agent (MainView: only while unlocked). */
export function SshConfirmMount() {
  const ssh = useBackend().ssh;
  if (ssh === undefined) {
    return null;
  }
  return <SshConfirmHost ssh={ssh} />;
}

/**
 * Shows the SSH agent's confirmation dialog whenever the backend reports one (spec/09 SA-18). The backend decides
 * the timeout and keeps one dialog at a time; the UI only shows the current one and passes the answer.
 */
export function SshConfirmHost({ ssh }: { ssh: SshAgentBackend }) {
  const [confirmation, setConfirmation] = useState<SshConfirmation | null>(null);

  useEffect(() => {
    let active = true;
    const refresh = () => {
      ssh.getConfirmation().then(
        (next) => {
          if (active) {
            setConfirmation(next);
          }
        },
        () => {
          if (active) {
            setConfirmation(null);
          }
        },
      );
    };
    refresh();
    const off = ssh.onRequest(refresh);
    return () => {
      active = false;
      off();
    };
  }, [ssh]);

  if (confirmation === null) {
    return null;
  }
  const answer = (decision: SshDecision) => {
    setConfirmation(null);
    // A dialog that ran out in the meantime is "not-found": nothing to do, the backend denied it already.
    ssh.answerConfirmation(confirmation.id, decision).catch(() => undefined);
  };
  return <SshConfirmDialog key={confirmation.id} confirmation={confirmation} onAnswer={answer} />;
}

interface DialogProps {
  confirmation: SshConfirmation;
  onAnswer: (decision: SshDecision) => void;
}

/**
 * Whether the agent caches a "10 Minuten" answer (spec/09 SA-18): never for forwarded requests and never for a
 * login without a session binding, whose destination and user come from the client and would hold for any server.
 */
function cacheable(c: SshConfirmation): boolean {
  return !c.forwarded && !(c.unbound && c.kind === 'login');
}

/**
 * The question itself. Everything shown comes from the agent's own parse of the request (key, kind, user or
 * namespace, destination host key); the program is best effort. "Ablehnen" comes first and has the focus; Escape
 * and a click outside deny. "10 Minuten" is offered only where the agent caches it (cacheable).
 */
export function SshConfirmDialog({ confirmation: c, onAnswer }: DialogProps) {
  const { t } = useI18n();
  const [armed, setArmed] = useState(false);
  const [now, setNow] = useState(Date.now);

  useEffect(() => {
    const arm = setTimeout(() => {
      setArmed(true);
    }, ARM_MS);
    const tick = setInterval(() => {
      setNow(Date.now());
    }, 1000);
    return () => {
      clearTimeout(arm);
      clearInterval(tick);
    };
  }, []);

  const seconds = Math.max(0, Math.ceil((Date.parse(c.expiresAt) - now) / 1000));
  const what = c.kind === 'login' ? t('ssh.kind.login', { user: c.user }) : t('ssh.kind.signature', { namespace: c.namespace });
  const key = [c.title, c.comment].filter((part) => part !== '').join(' · ');

  return (
    <Dialog
      open
      onOpenChange={() => {
        onAnswer('deny');
      }}
    >
      <DialogContent title={t('ssh.confirm.title')} description={t('ssh.confirm.body')} className="w-[min(520px,calc(100vw-32px))]">
        <dl className="m-0 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 px-[18px] py-3 text-sm">
          <dt className="text-muted">{t('ssh.confirm.key')}</dt>
          <dd className="m-0 min-w-0">
            <div className="truncate">{key}</div>
            <div className="font-mono text-xs break-all text-muted">{c.fingerprint}</div>
          </dd>
          <dt className="text-muted">{t('ssh.confirm.what')}</dt>
          <dd className="m-0">{what}</dd>
          <dt className="text-muted">{t('ssh.confirm.destination')}</dt>
          <dd className="m-0 font-mono text-xs break-all">
            {c.destination === '' ? t('ssh.confirm.destination.unknown') : c.destination}
          </dd>
          <dt className="text-muted">{t('ssh.confirm.program')}</dt>
          <dd className="m-0 font-mono text-xs break-all">{c.program === '' ? t('ssh.unknownProgram') : c.program}</dd>
        </dl>
        {c.unbound && <p className="m-0 px-[18px] pb-2 text-[13px] text-warn">{t('ssh.confirm.unbound')}</p>}
        {c.forwarded && <p className="m-0 px-[18px] pb-2 text-[13px] text-warn">{t('ssh.confirm.forwarded')}</p>}
        <p className="m-0 px-[18px] text-xs text-muted" aria-live="off">
          {t('ssh.confirm.remaining', { seconds })}
        </p>
        <div className="flex justify-end gap-2 px-[18px] py-3">
          <Button
            onClick={() => {
              onAnswer('deny');
            }}
          >
            {t('ssh.confirm.deny')}
          </Button>
          {cacheable(c) && (
            <Button
              disabled={!armed}
              onClick={() => {
                onAnswer('ten-minutes');
              }}
            >
              {t('ssh.confirm.tenMinutes')}
            </Button>
          )}
          <Button
            variant="primary"
            disabled={!armed}
            onClick={() => {
              onAnswer('once');
            }}
          >
            {t('ssh.confirm.once')}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
