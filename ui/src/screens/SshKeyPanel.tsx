import { useCallback, useId, useState } from 'react';
import { useBackend } from '../backend/context';
import { SSH_LOADS, type SshAgentBackend, type SshKeyInfo, type SshKeySettings, type SshLoad } from '../backend/ssh-types';
import { ErrorState, LoadingState } from '../components/common';
import { FormDialog } from '../components/formdialog';
import { Icon } from '../components/icons';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { useI18n, type I18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

/** Lifetimes offered in minutes; 0 keeps the key until the app locks. */
export const LIFETIMES = [0, 15, 60, 240, 480, 1440];

/** The SSH agent part of an ssh-key item (AP 2.12), shown where the backend has an agent. */
export function SshKeySection({ itemId }: { itemId: string }) {
  const ssh = useBackend().ssh;
  if (ssh === undefined) {
    return null;
  }
  return <SshKeyPanel ssh={ssh} itemId={itemId} />;
}

/**
 * Fingerprint, copying the public key and how this device loads the key: not, at every unlock or once, with a
 * lifetime and "unlock on demand" (device-local settings, spec/09 SA-7). The private key is never part of this.
 */
export function SshKeyPanel({ ssh, itemId }: { ssh: SshAgentBackend; itemId: string }) {
  const { t } = useI18n();
  const load = useCallback(() => Promise.all([ssh.getKey(itemId), ssh.getAgent()]), [ssh, itemId]);
  const { state, reload } = useAsync(load);
  return (
    <section aria-labelledby="ssh-key-heading" className="rounded-xl border border-line bg-panel px-4 py-3">
      <h3 id="ssh-key-heading" className="m-0 mb-2 flex items-center gap-2 text-sm font-semibold">
        <Icon name="key" className="text-muted" />
        {t('ssh.key.title')}
      </h3>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <KeyBody ssh={ssh} itemId={itemId} info={state.data[0]} agentOn={state.data[1].enabled} onSaved={reload} />
      )}
    </section>
  );
}

interface BodyProps {
  ssh: SshAgentBackend;
  itemId: string;
  info: SshKeyInfo;
  agentOn: boolean;
  onSaved: () => void;
}

function KeyBody({ ssh, itemId, info, agentOn, onSaved }: BodyProps) {
  const { t, tp } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const loadId = useId();
  const lifetimeId = useId();
  const [signing, setSigning] = useState(false);
  const [exporting, setExporting] = useState(false);

  if (info.problem === 'invalid') {
    return <p className="m-0 text-sm text-warn">{t('ssh.key.invalid')}</p>;
  }
  const save = (next: Partial<SshKeySettings>) => {
    const settings: SshKeySettings = {
      load: info.load,
      lifetimeMinutes: info.lifetimeMinutes,
      onDemand: info.onDemand,
      ...next,
    };
    ssh.setKey(itemId, settings).then(() => {
      notify(t('ssh.key.saved'));
      onSaved();
    }, fail);
  };
  const copy = () => {
    ssh.copyPublicKey(itemId).then((result) => {
      notify(t('ssh.key.copied', { seconds: result.clearsAfterSeconds }));
    }, fail);
  };
  const lifetimes = LIFETIMES.includes(info.lifetimeMinutes) ? LIFETIMES : [...LIFETIMES, info.lifetimeMinutes];

  return (
    <div className="flex flex-col gap-2.5 text-sm">
      <dl className="m-0 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1">
        <dt className="text-muted">{t('ssh.key.fingerprint')}</dt>
        <dd className="m-0 font-mono text-xs break-all">{info.fingerprint}</dd>
        <dt className="text-muted">{t('ssh.key.type')}</dt>
        <dd className="m-0">{info.keyType}</dd>
      </dl>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" onClick={copy}>
          {t('ssh.key.copyPublic')}
        </Button>
        {info.available && (
          <Button
            size="sm"
            onClick={() => {
              setSigning(true);
            }}
          >
            {t('ssh.git.open')}
          </Button>
        )}
        <Button
          size="sm"
          onClick={() => {
            setExporting(true);
          }}
        >
          {t('ssh.key.export')}
        </Button>
      </div>
      {info.gitSigning && <p className="m-0 text-muted">{t('ssh.git.on')}</p>}
      {exporting && (
        <FormDialog
          danger
          title={t('ssh.key.export.title')}
          description={t('ssh.key.export.body')}
          submit={t('ssh.key.export.confirm')}
          send={async (pin) => {
            const saved = await ssh.saveKey(itemId, pin);
            setExporting(false);
            if (saved) {
              notify(t('ssh.key.exported'));
            }
          }}
          onClose={() => {
            setExporting(false);
          }}
        />
      )}
      {signing && (
        <FormDialog
          title={t('ssh.git.title')}
          description={t('ssh.git.body')}
          submit={t('ssh.git.submit')}
          send={async () => {
            const result = await ssh.setUpGitSigning(itemId, info.fingerprint).catch((error: unknown) => {
              onSaved(); // the item may have another key by now: show that one
              throw error;
            });
            notify(t('ssh.git.copied', { seconds: result.clearsAfterSeconds }));
            setSigning(false);
            onSaved();
          }}
          onClose={() => {
            setSigning(false);
          }}
        >
          <pre className="m-0 rounded-lg border border-line bg-side px-3 py-2 font-mono text-xs break-all whitespace-pre-wrap">{info.gitSetup}</pre>
          <p className="m-0 text-muted">{t('ssh.git.host')}</p>
        </FormDialog>
      )}
      {info.problem === 'key-changed' && <p className="m-0 text-warn">{t('ssh.key.changed')}</p>}
      {info.available ? (
        <>
          {!agentOn && <p className="m-0 text-muted">{t('ssh.key.agentOff')}</p>}
          <div className="grid grid-cols-[max-content_1fr] items-center gap-x-4 gap-y-2">
            <label htmlFor={loadId} className="text-muted">
              {t('ssh.key.load')}
            </label>
            <select
              id={loadId}
              className="rounded-lg border border-line bg-panel px-2 py-1"
              value={info.load}
              onChange={(event) => {
                save({ load: event.target.value as SshLoad });
              }}
            >
              {SSH_LOADS.map((mode) => (
                <option key={mode} value={mode}>
                  {t(`ssh.key.load.${mode}`)}
                </option>
              ))}
            </select>
            <label htmlFor={lifetimeId} className="text-muted">
              {t('ssh.key.lifetime')}
            </label>
            <select
              id={lifetimeId}
              className="rounded-lg border border-line bg-panel px-2 py-1"
              value={info.lifetimeMinutes}
              disabled={info.load === 'off'}
              onChange={(event) => {
                save({ lifetimeMinutes: Number(event.target.value) });
              }}
            >
              {lifetimes.map((minutes) => (
                <option key={minutes} value={minutes}>
                  {lifetimeText(minutes, t, tp)}
                </option>
              ))}
            </select>
          </div>
          {info.load === 'always' && (
            <label className="flex items-start gap-2">
              <input
                type="checkbox"
                className="mt-0.5"
                checked={info.onDemand}
                onChange={(event) => {
                  save({ onDemand: event.target.checked });
                }}
              />
              <span>
                {t('ssh.key.onDemand')}
                <span className="block text-xs text-muted">{t('ssh.key.onDemand.hint')}</span>
              </span>
            </label>
          )}
          <p className="m-0 text-muted">
            {info.loaded ? t('ssh.key.loaded') : t('ssh.key.notLoaded')}
            {info.confirm && ` · ${t('ssh.key.confirm')}`}
          </p>
        </>
      ) : (
        <p className="m-0 text-muted">{t('ssh.key.unavailable')}</p>
      )}
    </div>
  );
}

/** "Bis zum Sperren", "15 Minuten", "1 Stunde", "4 Stunden", or minutes for other values. */
export function lifetimeText(minutes: number, t: I18n['t'], tp: I18n['tp']): string {
  if (minutes === 0) {
    return t('ssh.key.lifetime.0');
  }
  if (minutes % 60 === 0) {
    return tp('ssh.key.lifetime.hours', minutes / 60);
  }
  return t('ssh.key.lifetime.minutes', { count: minutes });
}
