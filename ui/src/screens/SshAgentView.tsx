import { useCallback, useId } from 'react';
import { useAppInfo, useBackend } from '../backend/context';
import type { SshAgentBackend, SshAgentStatus, SshLogEntry } from '../backend/ssh-types';
import { EmptyState, ErrorState, LoadingState } from '../components/common';
import { useFailure } from '../components/toast';
import { useI18n, type I18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

/** The "SSH-Agent" view of the sidebar, shown where the backend has an agent. */
export function SshAgentSection() {
  const ssh = useBackend().ssh;
  if (ssh === undefined) {
    return null;
  }
  return <SshAgentView ssh={ssh} />;
}

/** Agent on/off, its socket with the ~/.ssh/config hint, and the local signature log (spec/09 SA-20). */
export function SshAgentView({ ssh }: { ssh: SshAgentBackend }) {
  const { t } = useI18n();
  const load = useCallback(() => Promise.all([ssh.getAgent(), ssh.getLog()]), [ssh]);
  const { state, reload } = useAsync(load);
  return (
    <section aria-labelledby="ssh-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <div>
        <h2 id="ssh-heading" className="m-0 text-xl font-semibold">
          {t('ssh.agent.title')}
        </h2>
        <p className="m-0 text-sm text-muted">{t('ssh.agent.hint')}</p>
      </div>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <>
          <AgentStatus ssh={ssh} status={state.data[0]} onChanged={reload} />
          <SignatureLog entries={state.data[1]} />
        </>
      )}
    </section>
  );
}

function AgentStatus({ ssh, status, onChanged }: { ssh: SshAgentBackend; status: SshAgentStatus; onChanged: () => void }) {
  const { t, tp } = useI18n();
  const { platform } = useAppInfo();
  const fail = useFailure();
  const switchId = useId();
  if (!status.available) {
    return <p className="m-0 text-sm text-muted">{t('ssh.agent.unavailable')}</p>;
  }
  const socket = status.socket ?? '';
  return (
    <div className="flex flex-col gap-3 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
      <div className="flex items-center gap-2">
        <input
          id={switchId}
          type="checkbox"
          role="switch"
          checked={status.enabled}
          onChange={(event) => {
            ssh.setAgentEnabled(event.target.checked).then(onChanged, fail);
          }}
        />
        <label htmlFor={switchId} className="font-medium">
          {t('ssh.agent.enabled')}
        </label>
        <span className="ml-auto text-muted">{stateText(status, t, tp)}</span>
      </div>
      {status.problem !== null && (
        <p role="alert" className="m-0 text-warn">
          {t(`ssh.agent.problem.${status.problem}`)}
        </p>
      )}
      <div>
        <h3 className="m-0 text-sm font-semibold">{t('ssh.agent.setup')}</h3>
        <p className="m-0 text-muted">{t('ssh.agent.setup.hint')}</p>
        <pre className="m-0 mt-1 overflow-x-auto rounded-lg bg-side px-3 py-2 font-mono text-xs">
          {`Host example.org\n  IdentityAgent ${socket}`}
        </pre>
        <p className="m-0 mt-2 text-muted">{t('ssh.agent.setup.env')}</p>
        <pre className="m-0 mt-1 overflow-x-auto rounded-lg bg-side px-3 py-2 font-mono text-xs">
          {`export SSH_AUTH_SOCK=${socket}`}
        </pre>
      </div>
      {platform === 'linux' && <p className="m-0 text-xs text-muted">{t('ssh.agent.limit')}</p>}
    </div>
  );
}

function stateText(status: SshAgentStatus, t: I18n['t'], tp: I18n['tp']): string {
  if (!status.enabled) {
    return t('ssh.agent.off');
  }
  if (status.running) {
    return tp('ssh.agent.running', status.loadedKeys);
  }
  return t('ssh.agent.idle');
}

function SignatureLog({ entries }: { entries: SshLogEntry[] }) {
  const { t } = useI18n();
  return (
    <div className="flex flex-col gap-1.5">
      <div>
        <h3 className="m-0 text-base font-semibold">{t('ssh.log.title')}</h3>
        <p className="m-0 text-sm text-muted">{t('ssh.log.hint')}</p>
      </div>
      {entries.length === 0 ? (
        <EmptyState icon="key" title={t('ssh.log.title')} body={t('ssh.log.empty')} />
      ) : (
        <table className="w-full border-collapse text-left text-[13px]">
          <thead>
            <tr className="text-muted">
              <th className="py-1 pr-3 font-medium">{t('ssh.log.when')}</th>
              <th className="py-1 pr-3 font-medium">{t('ssh.log.key')}</th>
              <th className="py-1 pr-3 font-medium">{t('ssh.log.what')}</th>
              <th className="py-1 pr-3 font-medium">{t('ssh.log.program')}</th>
              <th className="py-1 font-medium">{t('ssh.log.result')}</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((entry, index) => (
              <LogRow key={`${entry.at}-${String(index)}`} entry={entry} />
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function LogRow({ entry }: { entry: SshLogEntry }) {
  const { t } = useI18n();
  const what: Record<SshLogEntry['kind'], string> = {
    login: t('ssh.kind.login', { user: entry.user }),
    signature: t('ssh.kind.signature', { namespace: entry.namespace }),
    unknown: t('ssh.kind.unknown'),
  };
  return (
    <tr className="border-t border-line align-top">
      <td className="py-1 pr-3 whitespace-nowrap">{new Date(entry.at).toLocaleString('de-DE')}</td>
      <td className="py-1 pr-3">
        <div>{entry.title ?? ''}</div>
        <div className="font-mono text-xs break-all text-muted">{entry.fingerprint}</div>
      </td>
      <td className="py-1 pr-3">{what[entry.kind]}</td>
      <td className="py-1 pr-3 font-mono text-xs break-all">{entry.program === '' ? t('ssh.unknownProgram') : entry.program}</td>
      <td className={entry.allowed ? 'py-1 text-ok' : 'py-1 text-bad'}>
        {entry.allowed ? t('ssh.log.allowed') : t('ssh.log.refused', { reason: entry.reason })}
      </td>
    </tr>
  );
}
