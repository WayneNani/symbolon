import { useCallback, useId, useState } from 'react';
import type { AgentBackend, AgentInfo, BrokerInfo } from '../backend/agent-types';
import type { ExposedItem } from '../backend/sharing-types';
import { ErrorState, LoadingState } from '../components/common';
import { useConfirm } from '../components/confirm';
import { FormDialog } from '../components/formdialog';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Label, Select } from '../components/ui/input';
import { useI18n, type I18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { windowText } from './AgentApprovalDialog';
import { MachineDialog } from './AgentEditor';

interface BrokerSectionProps {
  agents: AgentBackend;
  /** The agents of the account. */
  known: AgentInfo[];
  onOpenItem: (itemId: string) => void;
  onChanged: () => void;
}

/** The brokers: machines that read a vault without asking and issue short-lived access to agents (spec/22). */
export function BrokerSection({ agents, known, onOpenItem, onChanged }: BrokerSectionProps) {
  const { t } = useI18n();
  const id = useId();
  const load = useCallback(() => agents.brokers(), [agents]);
  const { state, reload } = useAsync(load);
  const [open, setOpen] = useState(false);
  const close = () => {
    setOpen(false);
  };
  const changed = () => {
    reload();
    onChanged();
  };
  return (
    <section aria-labelledby={id} className="flex flex-col gap-2.5 border-t border-line pt-3.5">
      <div>
        <h3 id={id} className="m-0 text-base font-semibold">
          {t('agents.broker.title')}
        </h3>
        <p className="m-0 text-sm text-muted">{t('agents.broker.hint')}</p>
      </div>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && state.data.length > 0 && (
        <ul className="m-0 flex list-none flex-col gap-2 p-0">
          {state.data.map((broker) => (
            <BrokerCard
              key={`${broker.machineId}/${broker.vaultId}`}
              broker={broker}
              lost={state.data.filter((b) => b.machineId === broker.machineId)}
              affected={known.filter((a) => a.state !== 'revoked' && a.secrets.some((s) => s.brokerId === broker.machineId)).map((a) => a.name)}
              remove={() => agents.removeBroker(broker.machineId)}
              onOpenItem={onOpenItem}
              onChanged={changed}
            />
          ))}
        </ul>
      )}
      <div>
        <Button
          onClick={() => {
            setOpen(true);
          }}
        >
          {t('agents.broker.new')}
        </Button>
      </div>
      {open && (
        <NewBrokerDialog
          agents={agents}
          onClose={close}
          onDone={() => {
            close();
            changed();
          }}
        />
      )}
    </section>
  );
}

interface CardProps {
  broker: BrokerInfo;
  /** Every vault that the machine reads, which its removal takes from it. */
  lost: BrokerInfo[];
  /** Names of the agents that get access through it. */
  affected: string[];
  remove: () => Promise<void>;
  onOpenItem: (itemId: string) => void;
  onChanged: () => void;
}

function BrokerCard({ broker, lost, affected, remove, onOpenItem, onChanged }: CardProps) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const { ask, dialog } = useConfirm();
  const vault = { vault: broker.vault };
  const renew = lost.flatMap((b) => b.items).filter((item) => item.title !== 'policy').map((item) => titleOf(item, t));
  const [tone, state, note] = stateOf(broker);

  const run = () => {
    remove()
      .then(() => {
        notify(t('agents.broker.removed'));
      }, fail)
      .finally(onChanged); // the server may refuse the broker already
  };

  return (
    <li className="flex flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
      <div className="flex items-center gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <b>{broker.vault}</b>
            <Badge tone={tone}>{t(state)}</Badge>
          </div>
          <div className="text-xs text-muted">{t('agents.broker.reads', vault)}</div>
          <div className="font-mono text-xs break-all text-muted">{t('agents.fingerprint', { fingerprint: broker.fingerprint })}</div>
        </div>
        {broker.policyId !== '' && (
          <Button
            onClick={() => {
              onOpenItem(broker.policyId);
            }}
          >
            {t('agents.broker.rules')}
          </Button>
        )}
        <Button
          variant="danger"
          aria-label={t('agents.broker.remove.label', vault)}
          onClick={() => {
            ask({
              title: t('agents.broker.remove.title'),
              body: t('agents.broker.remove.body', { vault: lost.map((b) => b.vault).join('“, „') }),
              details: (
                <div className="flex flex-col gap-2 text-sm">
                  {renew.length > 0 && <p className="m-0 text-warn">{t('agents.broker.remove.known', { items: renew.join(', ') })}</p>}
                  {affected.length > 0 && <p className="m-0">{t('agents.broker.remove.agents', { agents: affected.join(', ') })}</p>}
                </div>
              ),
              confirm: t('agents.broker.remove'),
              onConfirm: run,
            });
          }}
        >
          {t('agents.broker.remove')}
        </Button>
      </div>
      <div className="border-t border-line pt-2">
        {note !== null && <p className="m-0 text-muted">{t(note)}</p>}
        <ul className="m-0 flex list-none flex-col gap-1 p-0">
          {broker.roles.map((role) => (
            <li key={role.name} className="flex flex-wrap items-center gap-x-2">
              <span>{role.name}</span>
              {role.ssh && (
                <>
                  <span aria-hidden="true" className="text-muted">
                    →
                  </span>
                  <span className="font-mono text-xs break-all">{role.hosts.join(', ')}</span>
                </>
              )}
              <span className="ml-auto text-xs text-muted">
                {t(role.ssh ? 'agents.broker.role.ssh' : 'agents.broker.role.token', { window: windowText(role.maxSeconds, t) })}
              </span>
            </li>
          ))}
        </ul>
      </div>
      {dialog}
    </li>
  );
}

function stateOf({ active, valid, roles }: BrokerInfo) {
  if (!active) {
    return ['warn', 'agents.broker.state.stopped', 'agents.broker.stopped'] as const;
  }
  if (!valid) {
    return ['warn', 'agents.broker.state.norules', 'agents.broker.norules'] as const;
  }
  return ['ok', 'agents.broker.state.active', roles.length === 0 ? 'agents.broker.noroles' : null] as const;
}

function titleOf(item: ExposedItem, t: I18n['t']): string {
  return item.title === '' ? t('sharing.removed.unreadable') : item.title;
}

/** Sets up a broker: first its machine, then the vault that it reads. */
function NewBrokerDialog({ agents, onClose, onDone }: { agents: AgentBackend; onClose: () => void; onDone: () => void }) {
  const [compared, setCompared] = useState(false);
  return compared ? (
    <BrokerVaultDialog agents={agents} onClose={onClose} onDone={onDone} />
  ) : (
    <MachineDialog
      agents={agents}
      broker
      onClose={onClose}
      onNext={() => {
        setCompared(true);
      }}
    />
  );
}

function BrokerVaultDialog({ agents, onClose, onDone }: { agents: AgentBackend; onClose: () => void; onDone: () => void }) {
  const { t } = useI18n();
  const id = useId();
  const notify = useToast();
  const load = useCallback(() => agents.brokerVaults(), [agents]);
  const { state, reload } = useAsync(load);
  const [chosen, setChosen] = useState('');
  const vaults = state.status === 'ok' ? state.data : [];
  const vault = vaults.length === 1 ? vaults[0] : vaults.find((v) => v.vaultId === chosen); // of several, the user decides
  return (
    <FormDialog
      title={t('agents.broker.vault.title')}
      description={t('agents.broker.vault.body')}
      submit={t('agents.broker.vault.submit')}
      ready={vault !== undefined}
      send={async () => {
        await agents.saveBroker(vault?.vaultId ?? '');
        notify(t('agents.broker.created', { vault: vault?.vault ?? '' }));
        onDone();
      }}
      explain={(code) => (code === 'not-found' ? t('agents.machine.gone') : null)}
      onClose={onClose}
    >
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && vaults.length === 0 && <p className="m-0">{t('agents.broker.vault.none')}</p>}
      {vaults.length > 0 && (
        <>
          <div className="flex flex-col gap-1">
            <Label htmlFor={id}>{t('agents.broker.vault')}</Label>
            <Select
              id={id}
              value={vault?.vaultId ?? ''}
              onChange={(event) => {
                setChosen(event.target.value);
              }}
            >
              {vaults.length > 1 && (
                <option value="" disabled>
                  {t('agents.broker.vault.choose')}
                </option>
              )}
              {vaults.map((v) => (
                <option key={v.vaultId} value={v.vaultId}>
                  {v.vault}
                </option>
              ))}
            </Select>
            <p className="m-0 text-xs text-muted">{t('agents.broker.vault.hint')}</p>
          </div>
          {vault !== undefined && (
            <div>
              <p className="m-0 font-semibold">{t('agents.broker.vault.items')}</p>
              {vault.items.length === 0 && <p className="m-0 text-muted">{t('agents.broker.vault.empty')}</p>}
              <ul className="m-0 max-h-40 list-disc overflow-y-auto pl-5">
                {vault.items.map((item, i) => (
                  <li key={i}>{titleOf(item, t)}</li>
                ))}
              </ul>
            </div>
          )}
          <p className="m-0 text-warn">{t('agents.broker.vault.warning')}</p>
        </>
      )}
    </FormDialog>
  );
}
