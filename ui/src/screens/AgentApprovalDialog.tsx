import { useEffect, useState } from 'react';
import type { AgentApproval, AgentBackend, AgentDecision } from '../backend/agent-types';
import { useBackend } from '../backend/context';
import { Button } from '../components/ui/button';
import { Dialog, DialogContent } from '../components/ui/dialog';
import { type I18n, useI18n } from '../i18n';
import { useArmed } from '../lib/useArmed';

/** How often the UI asks the backend for open agent requests while the app is unlocked. */
export const AGENT_POLL_MS = 5_000;

/** Mounts the approval dialog where the backend has agent approvals (MainView: only while unlocked). */
export function AgentApprovalMount() {
  const agents = useBackend().agents;
  if (agents === undefined) {
    return null;
  }
  return <AgentApprovalHost agents={agents} />;
}

/**
 * Polls the backend for the open agent requests that passed the device's checks (spec/23 AG-9) and shows one dialog at
 * a time: the oldest one the user did not close. Escape (or a click outside) closes the dialog without deciding
 * (spec/23 §5); that request (that hash: another request under its id is shown anew) stays hidden until the app is
 * locked, which unmounts the host. The backend releases the value itself after "Freigeben"; the UI never sees it.
 */
export function AgentApprovalHost({ agents }: { agents: Pick<AgentBackend, 'getRequests' | 'answer'> }) {
  const [requests, setRequests] = useState<AgentApproval[]>([]);
  const [closed, setClosed] = useState<ReadonlySet<string>>(new Set());

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    // The next poll starts only after the answer to this one: polls must not pile up in the backend, which carries
    // them out one after the other.
    const show = (next: AgentApproval[]) => {
      if (active) {
        setRequests(next);
        timer = setTimeout(refresh, AGENT_POLL_MS);
      }
    };
    const refresh = () => {
      agents.getRequests().then(show, () => {
        show([]);
      });
    };
    refresh();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [agents]);

  const request = requests.find((r) => !closed.has(r.hash));
  if (request === undefined) {
    return null;
  }
  const answer = (decision: AgentDecision) => {
    setRequests((rs) => rs.filter((r) => r.hash !== request.hash));
    // A request that expired or was decided elsewhere in the meantime is "not-found": nothing to do.
    agents.answer(request.id, request.hash, decision).catch(() => undefined);
  };
  const close = () => {
    setClosed((c) => new Set(c).add(request.hash));
  };
  return <AgentApprovalDialog key={request.hash} request={request} onAnswer={answer} onClose={close} />;
}

/**
 * The secret as shown: the item (and field), or for a broker the role and the broker's short id (spec/23 AG-17), for
 * an SSH certificate also the host (AG-20), for a TOTP code that the key stays on the device (AG-23).
 */
function secretLabel(r: AgentApproval, t: I18n['t']): string {
  if (r.totp) {
    return t('agents.secret.totp', { secret: r.secret });
  }
  if (r.sshKey !== '') {
    return t('agents.secret.ssh', { secret: r.secret, host: r.destination, broker: r.broker.slice(0, 8) });
  }
  if (r.broker !== '') {
    return t('agents.secret.broker', { secret: r.secret, broker: r.broker.slice(0, 8) });
  }
  return r.field === '' ? r.secret : t('agents.secret.field', { secret: r.secret, field: r.field });
}

interface DialogProps {
  request: AgentApproval;
  onAnswer: (decision: AgentDecision) => void;
  /** Escape or a click outside: the dialog closes, nothing is decided (spec/23 §5). */
  onClose: () => void;
}

/** The window: whole hours as such, else minutes (at least 1); a TOTP code ends with its period at the latest. */
function Window({ r, t }: { r: AgentApproval; t: I18n['t'] }) {
  if (r.totp) {
    return <>{t('agents.window.totp', { minutes: wholeMinutes(r.windowSeconds) })}</>;
  }
  return <>{windowText(r.windowSeconds, t)}</>;
}

function wholeMinutes(seconds: number): number {
  return Math.max(1, Math.round(seconds / 60));
}

/** How long an approval holds: whole hours as such, else minutes. */
export function windowText(seconds: number, t: I18n['t']): string {
  const minutes = wholeMinutes(seconds);
  return minutes % 60 === 0 ? t('agents.window.hours', { n: minutes / 60 }) : t('agents.window.minutes', { n: minutes });
}

/**
 * What an approval allows: the allow rules, or for an SSH certificate logins as the role's principals (AG-20), for a
 * TOTP code the code for the destination (advisory: plain mode, AG-23).
 */
function Allowed({ r, t }: { r: AgentApproval; t: I18n['t'] }) {
  if (r.totp) {
    return <>{t('agents.allow.totp')}</>;
  }
  if (r.sshKey !== '') {
    return (
      <>
        {t('agents.allow.ssh')}
        <p className={r.mode === 'plain' ? 'm-0 text-xs text-warn' : 'm-0 text-xs'}>
          {r.mode === 'plain' ? t('agents.allow.advisory') : t('agents.allow.ssh.proxy')}
        </p>
      </>
    );
  }
  return (
    <>
      {r.allow.length === 0 ? (
        t('agents.allow.all')
      ) : (
        <ul className="m-0 list-none p-0">
          {r.allow.map((rule) => (
            <li key={rule.path} className="font-mono text-xs break-all">
              {rule.methods.join(', ')} {rule.path}
            </li>
          ))}
        </ul>
      )}
      {r.mode === 'plain' && r.allow.length > 0 ? (
        <p className="m-0 text-xs text-warn">{t('agents.allow.advisory')}</p>
      ) : null}
    </>
  );
}

/** How the secret is used: by the proxy or in plain, for an SSH certificate the key's place (AG-20). */
function modeLabel(r: AgentApproval, t: I18n['t']): string {
  if (r.totp) {
    return t('agents.mode.totp');
  }
  if (r.sshKey !== '') {
    return r.mode === 'plain' ? t('agents.mode.ssh.plain') : t('agents.mode.ssh.proxy');
  }
  return r.mode === 'plain' ? t('agents.mode.plain') : t('agents.mode.proxy');
}

/**
 * The question (spec/23 AG-10): the authenticated facts first (agent with its fingerprint, the confirmation code of
 * AG-27, secret, destination, use, allowed requests, window), then the agent's purpose, quoted and marked as
 * unverified. "Ablehnen" comes first and has the focus; Escape and a click
 * outside close the dialog without deciding (onClose). "Freigeben" is armed only after a moment, so a keystroke meant elsewhere never approves.
 */
export function AgentApprovalDialog({ request: r, onAnswer, onClose }: DialogProps) {
  const { t, relative } = useI18n();
  const armed = useArmed();
  const [now] = useState(Date.now);

  const secret = secretLabel(r, t);
  return (
    <Dialog
      open
      onOpenChange={onClose}
    >
      <DialogContent title={t('agents.title')} description={t('agents.body')} className="w-[min(560px,calc(100vw-32px))]">
        <dl className="m-0 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 px-[18px] py-3 text-sm">
          <dt className="text-muted">{t('agents.agent')}</dt>
          <dd className="m-0 min-w-0">
            <span className="block truncate font-semibold">{r.agent}</span>
            <span className="block font-mono text-xs break-all text-muted">
              {t('agents.fingerprint', { fingerprint: r.agentFingerprint })}
            </span>
          </dd>
          <dt className="text-muted">{t('agents.confirm')}</dt>
          <dd className="m-0 min-w-0">
            <span className="font-mono text-base font-semibold tracking-wider">{r.confirm}</span>
            <p className="m-0 text-xs text-muted">{t('agents.confirm.note')}</p>
          </dd>
          <dt className="text-muted">{t('agents.secret')}</dt>
          <dd className="m-0 min-w-0 break-words">{secret}</dd>
          <dt className="text-muted">{t('agents.destination')}</dt>
          <dd className="m-0 font-mono text-xs break-all">{r.destination}</dd>
          {r.sshKey === '' ? null : (
            <>
              <dt className="text-muted">{t('agents.sshKey')}</dt>
              <dd className="m-0 min-w-0">
                <span className="font-mono text-xs break-all">{r.sshKey}</span>
                <p className="m-0 text-xs text-muted">{t('agents.sshKey.note')}</p>
              </dd>
            </>
          )}
          <dt className="text-muted">{t('agents.mode')}</dt>
          <dd className={r.mode === 'plain' ? 'm-0 text-warn' : 'm-0'}>{modeLabel(r, t)}</dd>
          <dt className="text-muted">{t('agents.allow')}</dt>
          <dd className="m-0 min-w-0">
            <Allowed r={r} t={t} />
          </dd>
          <dt className="text-muted">{t('agents.window')}</dt>
          <dd className="m-0">
            <Window r={r} t={t} />
          </dd>
          <dt className="text-muted">{t('agents.requested')}</dt>
          <dd className="m-0">{relative(r.requestedAt, now)}</dd>
        </dl>
        <figure className="m-0 mx-[18px] rounded border border-border px-3 py-2 text-sm">
          <figcaption className="text-xs text-muted">
            {t('agents.purpose')} · {t('agents.purpose.note')}
          </figcaption>
          <blockquote className="m-0 mt-1 break-words italic">
            {r.purpose === '' ? t('agents.purpose.none') : `„${r.purpose}“`}
          </blockquote>
        </figure>
        <div className="flex justify-end gap-2 px-[18px] py-3">
          <Button
            onClick={() => {
              onAnswer('deny');
            }}
          >
            {t('agents.deny')}
          </Button>
          <Button
            variant="primary"
            disabled={!armed}
            onClick={() => {
              onAnswer('approve');
            }}
          >
            {t('agents.approve')}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
