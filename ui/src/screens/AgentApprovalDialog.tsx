import { useCallback, useEffect, useState } from 'react';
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

interface Approvals {
  requests: readonly AgentApproval[];
  /** The hashes the user decided or closed. */
  closed: ReadonlySet<string>;
  /** The request on the screen; it stays until the user decided or closed it, also when it is no longer listed. */
  shown: AgentApproval | undefined;
  /** A decision is under way: no dialog until its answer. */
  deciding: boolean;
  /** The last decision about the request shown failed. */
  failed: boolean;
}

/** Without the request shown, which the user decided or closed. */
function without(s: Approvals, hash: string): Approvals {
  return { ...s, closed: new Set(s.closed).add(hash), shown: undefined, deciding: false, failed: false };
}

/**
 * Polls the backend for the open agent requests that passed the device's checks (spec/23 AG-9) and shows one dialog at
 * a time: the oldest one the user did not close. No other request takes its place by itself (spec/23 §5): the next one
 * shows once the user decided, and that went through, or closed the dialog with Escape or a click outside, which decides
 * nothing. A closed request (that hash: another request under its id is a new question) stays hidden until the app is
 * locked, which unmounts the host. The backend releases the value itself after "Freigeben"; the UI never sees it.
 */
export function AgentApprovalHost({ agents }: { agents: Pick<AgentBackend, 'getRequests' | 'answer'> }) {
  const [state, setState] = useState<Approvals>({ requests: [], closed: new Set(), shown: undefined, deciding: false, failed: false });
  const update = useCallback((change: (s: Approvals) => Approvals) => {
    setState((before) => {
      const s = change(before);
      return { ...s, shown: s.shown ?? s.requests.find((r) => !s.closed.has(r.hash)) };
    });
  }, []);

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    // The next poll starts only after the answer to this one: polls must not pile up in the backend, which carries
    // them out one after the other. One that failed says nothing about the requests: they stay as they were.
    const next = (requests?: AgentApproval[]) => {
      if (active) {
        if (requests !== undefined) {
          update((s) => ({ ...s, requests }));
        }
        timer = setTimeout(refresh, AGENT_POLL_MS);
      }
    };
    const refresh = () => {
      agents.getRequests().then(next, () => {
        next();
      });
    };
    refresh();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [agents, update]);

  const { shown, requests, deciding, failed } = state;
  if (shown === undefined || deciding) {
    return null;
  }
  const { id, hash } = shown;
  const done = () => {
    update((s) => without(s, hash));
  };
  const answer = (decision: AgentDecision) => {
    update((s) => ({ ...s, deciding: true }));
    agents.answer(id, hash, decision).then(done, () => {
      update((s) => ({ ...s, deciding: false, failed: true }));
    });
  };
  // While a decision runs there is no dialog, so after a failure it is a new one and "Freigeben" is armed anew.
  return (
    <AgentApprovalDialog
      key={hash}
      request={shown}
      gone={!requests.some((r) => r.hash === hash)}
      failed={failed}
      onAnswer={answer}
      onClose={done}
    />
  );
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
  /** It is no longer open: nothing to decide, only to close. */
  gone: boolean;
  /** The last decision about it failed. */
  failed: boolean;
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
 * unverified. "Ablehnen" comes first and has the focus ("Schließen" once the request is gone); Escape and a click
 * outside close the dialog without deciding (onClose). "Freigeben" is armed only after a moment, so a keystroke meant
 * elsewhere never approves.
 */
export function AgentApprovalDialog({ request: r, gone, failed, onAnswer, onClose }: DialogProps) {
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
        {(gone || failed) && (
          <p role="alert" className="m-0 px-[18px] pt-3 text-[13px] text-bad">
            {t(gone ? 'agents.gone' : 'agents.failed')}
          </p>
        )}
        <div className="flex justify-end gap-2 px-[18px] py-3">
          <Button
            onClick={() => {
              if (gone) {
                onClose();
              } else {
                onAnswer('deny');
              }
            }}
          >
            {t(gone ? 'agents.close' : 'agents.deny')}
          </Button>
          <Button
            variant="primary"
            disabled={!armed || gone}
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
