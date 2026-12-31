import { useCallback, useEffect, useId, useState } from 'react';
import type { AgentBackend, AgentChoice, AgentInfo, WaitingMachine } from '../backend/agent-types';
import { useBackend } from '../backend/context';
import type { FieldKind, VaultSummary } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { FormDialog, TextField } from '../components/formdialog';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Label, Select, Textarea } from '../components/ui/input';
import { useI18n, type I18n, type MessageKey } from '../i18n';
import { de } from '../i18n/de';
import { choiceKey, draftOf, formOf, onlyPlain, secretOf, sourceOf, windowsOf, withField, withMode, type SecretForm } from '../lib/agentform';
import { useAsync } from '../lib/useAsync';
import { windowText } from './AgentApprovalDialog';

const POLL_MS = 3000;
const EXPIRES_DAYS = [30, 90, 365, 0];

/** Sets up a new agent: first its machine, then what it may ask for (spec/23 AG-1). */
export function NewAgentDialog({ agents, onClose, onDone }: { agents: AgentBackend; onClose: () => void; onDone: () => void }) {
  const [machine, setMachine] = useState<WaitingMachine | null>(null);
  return machine === null ? (
    <MachineDialog agents={agents} onClose={onClose} onNext={setMachine} />
  ) : (
    <AgentDialog agents={agents} agent={null} machine={machine.name} onClose={onClose} onDone={onDone} />
  );
}

interface MachineDialogProps {
  agents: AgentBackend;
  /** The machine becomes a broker, not an agent. */
  broker?: boolean;
  onClose: () => void;
  onNext: (machine: WaitingMachine) => void;
}

/** The machine of an agent or a broker: the command for it, and its fingerprint, which only the user can bring over. */
export function MachineDialog({ agents, broker = false, onClose, onNext }: MachineDialogProps) {
  const { t } = useI18n();
  const id = useId();
  const notify = useToast();
  const fail = useFailure();
  const open = useCallback(() => agents.openWindow(broker), [agents, broker]);
  const command = useAsync(open);
  const list = useCallback(() => agents.waiting(), [agents]);
  const { state, reload } = useAsync(list);
  const [chosen, setChosen] = useState('');
  const [fingerprint, setFingerprint] = useState('');
  useEffect(() => {
    const timer = setInterval(reload, POLL_MS);
    return () => {
      clearInterval(timer);
    };
  }, [reload]);
  const machines = state.status === 'ok' ? state.data : [];
  const machine = machines.find((m) => m.id === chosen) ?? machines[0];
  return (
    <FormDialog
      title={t(broker ? 'agents.broker.machine.title' : 'agents.machine.title')}
      description={t(broker ? 'agents.broker.machine.body' : 'agents.machine.body')}
      submit={t('agents.machine.next')}
      ready={machine !== undefined && fingerprint.trim() !== ''}
      send={async () => {
        const { id: machineId, name } = machine as WaitingMachine;
        await agents.compare(machineId, fingerprint.trim());
        onNext({ id: machineId, name });
      }}
      explain={(code) => {
        if (code === 'not-found') {
          return t('agents.machine.gone');
        }
        return code === 'invalid' ? t('agents.machine.wrong') : null;
      }}
      onClose={onClose}
    >
      {command.state.status === 'loading' && <LoadingState />}
      {command.state.status === 'error' && <ErrorState code={command.state.code} onRetry={command.reload} />}
      {command.state.status === 'ok' && (
        <>
          <pre className="m-0 rounded-lg border border-line bg-side px-3 py-2 font-mono text-xs break-all whitespace-pre-wrap">{command.state.data}</pre>
          <div>
            <Button
              size="sm"
              onClick={() => {
                agents.copyCommand(broker).then(() => {
                  notify(t('agents.machine.copied'));
                }, fail);
              }}
            >
              {t('agents.machine.copy')}
            </Button>
          </div>
          <div role="status">
            {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
            {state.status !== 'error' && machine === undefined && <p className="m-0 text-muted">{t('agents.machine.none')}</p>}
          </div>
        </>
      )}
      {machine !== undefined && (
        <>
          <div className="flex flex-col gap-1">
            <Label htmlFor={id}>{t('agents.machine.found')}</Label>
            <Select
              id={id}
              value={machine.id}
              onChange={(event) => {
                setChosen(event.target.value);
              }}
            >
              {machines.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.name}
                </option>
              ))}
            </Select>
          </div>
          <TextField label={t('agents.machine.fingerprint')} value={fingerprint} onChange={setFingerprint} mono />
          <p className="m-0 text-xs text-muted">{t('agents.machine.fingerprint.hint')}</p>
        </>
      )}
    </FormDialog>
  );
}

interface AgentDialogProps {
  agents: AgentBackend;
  /** The agent to change, null for the machine compared last. */
  agent: AgentInfo | null;
  /** The name a new machine gave itself. */
  machine?: string;
  onClose: () => void;
  onDone: () => void;
}

/** What an agent may ask for: the secrets of one vault, each with its destinations and how the agent gets it. */
export function AgentDialog({ agents, agent, machine = '', onClose, onDone }: AgentDialogProps) {
  const { t } = useI18n();
  const id = useId();
  const backend = useBackend();
  const notify = useToast();
  const [name, setName] = useState(agent?.name ?? machine);
  const [vaultId, setVaultId] = useState(agent?.vaultId ?? '');
  const [secrets, setSecrets] = useState(() => (agent === null ? [] : formOf(agent)));
  const [expiresDays, setExpiresDays] = useState(agent === null ? 90 : -1);
  const load = useCallback(async () => {
    const { vaults } = await backend.getOverview();
    const own = vaults.filter((vault) => vault.writable);
    const vault = vaultId === '' ? (own[0]?.id ?? '') : vaultId;
    return { vaults: own, vault, choices: await agents.choices(vault) };
  }, [agents, backend, vaultId]);
  const { state, reload } = useAsync(load);
  const change = (next: SecretForm) => {
    setSecrets(secrets.map((secret) => (secret.key === next.key ? next : secret)));
  };
  return (
    <FormDialog
      title={agent === null ? t('agents.form.title') : t('agents.form.edit', { agent: agent.name })}
      description={t('agents.form.body')}
      submit={t(agent === null ? 'agents.form.submit.new' : 'agents.form.submit.edit')}
      ready={state.status === 'ok' && name.trim() !== '' && secrets.length > 0 && secrets.every((s) => s.hosts.trim() !== '')}
      send={async () => {
        const vault = (state as { data: { vault: string } }).data.vault;
        await agents.save({ agentId: agent?.id ?? '', revision: agent?.revision ?? '', name, vaultId: vault, expiresDays, secrets: secrets.map(draftOf) });
        notify(t(agent === null ? 'agents.form.created' : 'agents.form.saved', { agent: name.trim() }));
        onDone();
      }}
      explain={(code) => {
        if (code === 'changed') {
          return t('agents.form.changed');
        }
        return code === 'invalid' ? t('agents.form.invalid') : null;
      }}
      onClose={onClose}
    >
      <TextField label={t('agents.form.name')} value={name} onChange={setName} />
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <>
          {agent === null && (
            <VaultSelect
              vaults={state.data.vaults}
              value={state.data.vault}
              onChange={(next) => {
                setVaultId(next);
                setSecrets([]); // the secrets of an agent are in its vault
              }}
            />
          )}
          {secrets.map((secret) => (
            <SecretFields
              key={secret.key}
              secret={secret}
              choice={state.data.choices.find((c) => choiceKey(c) === sourceOf(secret))}
              onChange={change}
              onRemove={() => {
                setSecrets(secrets.filter((other) => other.key !== secret.key));
              }}
            />
          ))}
          <AddSecret
            choices={state.data.choices}
            vault={state.data.vaults.find((vault) => vault.id === state.data.vault)?.name ?? agent?.vault ?? ''}
            onAdd={(choice) => {
              setSecrets([...secrets, secretOf(choice, secrets)]);
            }}
          />
        </>
      )}
      <div className="flex flex-col gap-1">
        <Label htmlFor={id}>{t('agents.form.expires')}</Label>
        <Select
          id={id}
          value={expiresDays}
          onChange={(event) => {
            setExpiresDays(Number(event.target.value));
          }}
        >
          {agent !== null && <option value={-1}>{t('agents.form.expires.keep')}</option>}
          {EXPIRES_DAYS.map((days) => (
            <option key={days} value={days}>
              {days === 0 ? t('agents.form.expires.0') : t('agents.form.expires.days', { days })}
            </option>
          ))}
        </Select>
      </div>
    </FormDialog>
  );
}

function VaultSelect({ vaults, value, onChange }: { vaults: VaultSummary[]; value: string; onChange: (id: string) => void }) {
  const { t } = useI18n();
  const id = useId();
  return (
    <div className="flex flex-col gap-1">
      <Label htmlFor={id}>{t('agents.form.vault')}</Label>
      <Select
        id={id}
        value={value}
        onChange={(event) => {
          onChange(event.target.value);
        }}
      >
        {vaults.map((vault) => (
          <option key={vault.id} value={vault.id}>
            {vault.name}
          </option>
        ))}
      </Select>
    </div>
  );
}

function AddSecret({ choices, vault, onAdd }: { choices: AgentChoice[]; vault: string; onAdd: (choice: AgentChoice) => void }) {
  const { t } = useI18n();
  const id = useId();
  if (choices.length === 0) {
    return <p className="m-0 text-muted">{t('agents.form.add.empty')}</p>;
  }
  const brokers = [...new Set(choices.filter((choice) => choice.role !== null).map((choice) => choice.broker))];
  const groups = ['', ...brokers].map((broker) => ({
    label: broker === '' ? t('agents.form.add.vault', { vault }) : t(brokers.length === 1 ? 'agents.form.add.broker' : 'agents.form.add.brokers', { broker }),
    choices: choices.filter((choice) => choice.broker === broker),
  }));
  return (
    <div className="flex flex-col gap-1">
      <Label htmlFor={id}>{t('agents.form.add')}</Label>
      <Select
        id={id}
        value=""
        onChange={(event) => {
          onAdd(choices.find((choice) => choiceKey(choice) === event.target.value) as AgentChoice);
        }}
      >
        <option value="" disabled>
          {t('agents.form.add.none')}
        </option>
        {groups
          .filter((group) => group.choices.length > 0)
          .map((group) => (
            <optgroup key={group.label} label={group.label}>
              {group.choices.map((choice) => (
                <option key={choiceKey(choice)} value={choiceKey(choice)} disabled={choice.foreign}>
                  {choice.foreign ? t('agents.form.foreign', { title: choice.title }) : [choice.title, ...(choice.role?.hosts ?? [])].join(' · ')}
                </option>
              ))}
            </optgroup>
          ))}
      </Select>
      {choices.some((choice) => choice.foreign) && <p className="m-0 text-xs text-muted">{t('agents.form.foreign.hint')}</p>}
    </div>
  );
}

/** The option of the one-time code; field names cannot contain a line break. */
const CODE = '\n';

interface SecretFieldsProps {
  secret: SecretForm;
  /** The item or role; undefined if it is gone or this device cannot read it. */
  choice: AgentChoice | undefined;
  onChange: (secret: SecretForm) => void;
  onRemove: () => void;
}

function SecretFields({ secret, choice, onChange, onRemove }: SecretFieldsProps) {
  const { t } = useI18n();
  const id = useId();
  const title = secret.title === '' ? secret.handle : secret.title;
  const field = secret.totp ? null : secret.field;
  const broker = secret.brokerId !== '';
  const fixed = !broker && onlyPlain(choice, field);
  return (
    <fieldset className="m-0 flex flex-col gap-2 rounded-xl border border-line px-3 py-2.5">
      <legend className="px-1 font-semibold">{title}</legend>
      {broker && (
        <p className="m-0 text-muted">
          {t(secret.ssh ? 'agents.form.broker.ssh' : 'agents.form.broker.token')}
          {!secret.plain && ` ${t(secret.ssh ? 'agents.form.broker.ssh.proxy' : 'agents.form.broker.token.proxy')}`}
        </p>
      )}
      {choice === undefined && <p className="m-0 text-warn">{t(broker ? 'agents.form.broker.gone' : 'agents.form.gone')}</p>}
      {choice !== undefined && choice.fields.length + (choice.totp ? 1 : 0) > 1 && (
        <Row id={`${id}-field`} label={t('agents.form.field')}>
          <Select
            id={`${id}-field`}
            value={field ?? CODE}
            onChange={(event) => {
              onChange(withField(secret, choice, event.target.value === CODE ? null : event.target.value));
            }}
          >
            {choice.fields.map((f) => (
              <option key={f.name} value={f.name}>
                {fieldText(f.name, t)}
              </option>
            ))}
            {choice.totp && <option value={CODE}>{t('agents.form.field.totp')}</option>}
          </Select>
        </Row>
      )}
      <TextField
        label={t(secret.ssh ? 'agents.form.servers' : 'agents.form.hosts')}
        value={secret.hosts}
        onChange={(hosts) => {
          onChange({ ...secret, hosts });
        }}
      />
      {!secret.ssh && <p className="m-0 text-xs text-muted">{t('agents.form.hosts.hint')}</p>}
      {secret.ssh && choice?.role != null && <p className="m-0 text-xs text-muted">{t('agents.form.servers.hint', { hosts: choice.role.hosts.join(', ') })}</p>}
      <div className="flex flex-wrap gap-3">
        <Row id={`${id}-window`} label={t('agents.form.window')}>
          <Select
            id={`${id}-window`}
            value={secret.windowSeconds}
            onChange={(event) => {
              onChange({ ...secret, windowSeconds: Number(event.target.value) });
            }}
          >
            {windowsOf(secret, choice).map((seconds) => (
              <option key={seconds} value={seconds}>
                {windowText(seconds, t)}
              </option>
            ))}
          </Select>
        </Row>
        {!broker && (
          <Row id={`${id}-mode`} label={t('agents.form.mode')}>
            <Select
              id={`${id}-mode`}
              value={secret.plain ? 'plain' : 'proxy'}
              disabled={fixed}
              onChange={(event) => {
                onChange(withMode(secret, event.target.value === 'plain'));
              }}
            >
              <option value="proxy">{t('agents.form.mode.proxy')}</option>
              <option value="plain">{t('agents.form.mode.plain')}</option>
            </Select>
          </Row>
        )}
      </div>
      {secret.plain && (
        <p className="m-0 text-xs text-warn">
          {fixed && `${t('agents.form.mode.short')} `}
          {t('agents.form.mode.plain.hint')}
        </p>
      )}
      <details>
        <summary className="cursor-pointer text-muted">{t('agents.form.more')}</summary>
        <div className="flex flex-col gap-2 pt-2">
          {!secret.totp && !secret.ssh && (
            <>
              <Label htmlFor={`${id}-rules`}>{t('agents.form.rules')}</Label>
              <Textarea
                id={`${id}-rules`}
                className="font-mono"
                spellCheck={false}
                value={secret.allow}
                onChange={(event) => {
                  onChange({ ...secret, allow: event.target.value });
                }}
              />
              <p className="m-0 text-xs text-muted">{t('agents.form.rules.hint')}</p>
            </>
          )}
          <TextField
            label={t('agents.form.handle')}
            value={secret.handle}
            mono
            onChange={(handle) => {
              onChange({ ...secret, handle });
            }}
          />
        </div>
      </details>
      <div>
        <Button size="sm" aria-label={t('agents.form.remove.label', { secret: title })} onClick={onRemove}>
          {t('agents.form.remove')}
        </Button>
      </div>
    </fieldset>
  );
}

function Row({ id, label, children }: { id: string; label: string; children: React.ReactNode }) {
  return (
    <div className="flex min-w-32 flex-1 flex-col gap-1">
      <Label htmlFor={id}>{label}</Label>
      {children}
    </div>
  );
}

/** A field by the name of its kind, or by the label the user gave it. */
function fieldText(name: string, t: I18n['t']): string {
  if (name === '') {
    return t('agents.form.field.main');
  }
  const key = `kind.${name as FieldKind}` satisfies MessageKey;
  return key in de ? t(key) : name;
}
