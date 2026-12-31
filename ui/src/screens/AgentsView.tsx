import { useCallback, useState } from 'react';
import type { AgentBackend, AgentInfo, AgentSecretInfo } from '../backend/agent-types';
import { useBackend } from '../backend/context';
import { EmptyState, ErrorState, LoadingState } from '../components/common';
import { useConfirm } from '../components/confirm';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { windowText } from './AgentApprovalDialog';
import { AgentDialog, NewAgentDialog } from './AgentEditor';
import { BrokerSection } from './BrokerSection';

interface ViewProps {
  onOpenItem: (itemId: string) => void;
  onChanged: () => void;
}

/** The "KI-Agenten" view of the sidebar, shown where the backend has agents (spec/23). */
export function AgentsSection(props: ViewProps) {
  const agents = useBackend().agents;
  if (agents === undefined) {
    return null;
  }
  return <AgentsView agents={agents} {...props} />;
}

/** The account's agents, what each may ask for, and their revocation (spec/23 AG-5); below them the brokers. */
export function AgentsView({ agents, onOpenItem, onChanged }: ViewProps & { agents: AgentBackend }) {
  const { t } = useI18n();
  const load = useCallback(() => agents.list(), [agents]);
  const { state, reload } = useAsync(load);
  const [open, setOpen] = useState<AgentInfo | 'new' | null>(null);
  const close = () => {
    setOpen(null);
  };
  const done = () => {
    close();
    reload();
    onChanged();
  };
  return (
    <section aria-labelledby="agents-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <div>
        <h2 id="agents-heading" className="m-0 text-xl font-semibold">
          {t('agents.list.title')}
        </h2>
        <p className="m-0 text-sm text-muted">{t('agents.list.hint')}</p>
      </div>
      <div>
        <Button
          variant="primary"
          onClick={() => {
            setOpen('new');
          }}
        >
          {t('agents.new')}
        </Button>
      </div>
      {open === 'new' && <NewAgentDialog agents={agents} onClose={close} onDone={done} />}
      {open !== null && open !== 'new' && <AgentDialog agents={agents} agent={open} onClose={close} onDone={done} />}
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && state.data.length === 0 && (
        <EmptyState icon="code" title={t('agents.list.empty')} body={t('agents.list.empty.body')} />
      )}
      {state.status === 'ok' && state.data.length > 0 && (
        <ul className="m-0 flex list-none flex-col gap-2 p-0">
          {state.data.map((agent) => (
            <AgentCard
              key={agent.id}
              agent={agent}
              revoke={() => agents.revoke(agent.id)}
              onEdit={() => {
                setOpen(agent);
              }}
              onChanged={() => {
                reload();
                onChanged();
              }}
            />
          ))}
        </ul>
      )}
      <BrokerSection agents={agents} known={state.status === 'ok' ? state.data : []} onOpenItem={onOpenItem} onChanged={onChanged} />
    </section>
  );
}

const TONES = { active: 'ok', expired: 'warn', revoked: 'neutral' } as const;

interface CardProps {
  agent: AgentInfo;
  revoke: () => Promise<void>;
  onEdit: () => void;
  onChanged: () => void;
}

function AgentCard({ agent, revoke, onEdit, onChanged }: CardProps) {
  const { t, date } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const { ask, dialog } = useConfirm();
  const revoked = agent.state === 'revoked';
  const name = { agent: agent.name };
  const seen = agent.secrets.filter((secret) => secret.plain).map((secret) => secret.secret || secret.handle);

  const run = () => {
    revoke().then(
      () => {
        notify(t(revoked ? 'agents.removed' : 'agents.revoked', name));
        onChanged();
      },
      (error: unknown) => {
        fail(error);
        onChanged(); // the server may refuse the agent already
      },
    );
  };

  return (
    <li className="flex flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
      <div className="flex items-center gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <b>{agent.name}</b>
            <Badge tone={TONES[agent.state]}>{t(`agents.list.state.${agent.state}`)}</Badge>
          </div>
          <div className="text-xs text-muted">
            {t('agents.list.vault', { vault: agent.vault })}
            {agent.expiresAt !== '' && ` · ${t('agents.list.expires', { date: date(agent.expiresAt) })}`}
          </div>
          <div className="font-mono text-xs break-all text-muted">{t('agents.fingerprint', { fingerprint: agent.fingerprint })}</div>
        </div>
        {!revoked && (
          <Button aria-label={t('agents.edit.label', name)} onClick={onEdit}>
            {t('agents.edit')}
          </Button>
        )}
        {revoked ? (
          <Button aria-label={t('agents.remove.label', name)} onClick={run}>
            {t('agents.remove')}
          </Button>
        ) : (
          <Button
            variant="danger"
            aria-label={t('agents.revoke.label', name)}
            onClick={() => {
              ask({
                title: t('agents.revoke.title', name),
                body: t('agents.revoke.body'),
                details: seen.length > 0 && <p className="m-0 text-sm text-warn">{t('agents.revoke.plain', { secrets: seen.join(', ') })}</p>,
                confirm: t('agents.revoke'),
                onConfirm: run,
              });
            }}
          >
            {t('agents.revoke')}
          </Button>
        )}
      </div>
      <ul className="m-0 flex list-none flex-col gap-1 border-t border-line p-0 pt-2">
        {agent.secrets.map((secret) => (
          <SecretRow key={secret.handle} secret={secret} />
        ))}
      </ul>
      {dialog}
    </li>
  );
}

function SecretRow({ secret }: { secret: AgentSecretInfo }) {
  const { t } = useI18n();
  return (
    <li className="flex flex-wrap items-center gap-x-2">
      <span className={secret.secret === '' ? 'text-muted' : ''}>
        {secret.secret === '' ? t('agents.list.gone', { handle: secret.handle }) : secret.secret}
      </span>
      <span aria-hidden="true" className="text-muted">
        →
      </span>
      <span className="font-mono text-xs break-all">{secret.destination}</span>
      {secret.plain && <Badge tone="warn">{t('agents.list.plain')}</Badge>}
      <span className="ml-auto text-xs text-muted">{t('agents.list.window', { window: windowText(secret.windowSeconds, t) })}</span>
    </li>
  );
}
