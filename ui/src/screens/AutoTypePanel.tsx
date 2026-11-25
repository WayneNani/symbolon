import { useCallback, useId, useState, type SyntheticEvent } from 'react';
import type { AutoTypeBackend, AutoTypeReason, AutoTypeResult, AutoTypeStatus, ItemAutoType } from '../backend/autotype-types';
import { useBackend } from '../backend/context';
import { errorCode } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { Icon } from '../components/icons';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n, type MessageKey } from '../i18n';
import { useAsync } from '../lib/useAsync';

/** The text of an unavailable reason (spec/25 TY-20); the backend gives one whenever it cannot type. */
function reasonKey(reason: AutoTypeReason): MessageKey {
  return `autotype.unavailable.${reason}` as MessageKey;
}

/** The text of a run's outcome (TY-16). */
function resultKey(result: AutoTypeResult): MessageKey {
  return result.reason === '' ? 'autotype.typed' : `autotype.aborted.${result.reason}`;
}

/** Texts of refusals that need more than the generic error (TY-6, TY-9, TY-10). */
const REFUSALS: Partial<Record<string, MessageKey>> = {
  cancelled: 'autotype.denied',
  'not-found': 'autotype.missing',
  invalid: 'autotype.badValue',
};

/** Auto-Type of a login item (spec/25), where the backend has it and the user switched it on. */
export function AutoTypeSection({ itemId }: { itemId: string }) {
  const autoType = useBackend().autoType;
  if (autoType === undefined) {
    return null;
  }
  return <AutoTypePanel autoType={autoType} itemId={itemId} />;
}

export function AutoTypePanel({ autoType, itemId }: { autoType: AutoTypeBackend; itemId: string }) {
  const { t } = useI18n();
  const load = useCallback(() => Promise.all([autoType.getStatus(), autoType.getItem(itemId)]), [autoType, itemId]);
  const { state, reload } = useAsync(load);
  if (state.status === 'ok' && !state.data[0].enabled) {
    return null;
  }
  return (
    <section aria-labelledby="autotype-heading" className="flex flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3">
      <h3 id="autotype-heading" className="m-0 flex items-center gap-2 text-sm font-semibold">
        <Icon name="key" className="text-muted" />
        {t('autotype.title')}
      </h3>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <AutoTypeBody autoType={autoType} itemId={itemId} status={state.data[0]} item={state.data[1]} onSaved={reload} />
      )}
    </section>
  );
}

interface BodyProps {
  autoType: AutoTypeBackend;
  itemId: string;
  status: AutoTypeStatus;
  item: ItemAutoType;
  onSaved: () => void;
}

function AutoTypeBody({ autoType, itemId, status, item, onSaved }: BodyProps) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [running, setRunning] = useState(false);

  if (!status.available) {
    return <p className="m-0 text-sm text-muted">{t(reasonKey(status.reason))}</p>;
  }
  const start = () => {
    setRunning(true);
    autoType.run(itemId).then(
      (result) => {
        setRunning(false);
        notify(t(resultKey(result)));
      },
      (error: unknown) => {
        setRunning(false);
        const key = REFUSALS[errorCode(error)];
        if (key === undefined) {
          fail(error);
          return;
        }
        notify(t(key));
      },
    );
  };
  return (
    <>
      {running ? (
        <div role="status" className="flex items-center gap-2 text-sm">
          <span className="min-w-0 flex-1">{t('autotype.countdown')}</span>
          <Button
            size="sm"
            onClick={() => {
              autoType.cancel().catch(fail);
            }}
          >
            {t('autotype.cancel')}
          </Button>
        </div>
      ) : (
        <div>
          <Button variant="primary" onClick={start}>
            <Icon name="key" />
            {t('autotype.run')}
          </Button>
        </div>
      )}
      <p className="m-0 text-xs text-muted">{t('autotype.hint', { seconds: status.countdownSeconds })}</p>
      <SequenceEditor key={item.sequence} autoType={autoType} itemId={itemId} item={item} onSaved={onSaved} />
    </>
  );
}

interface EditorProps {
  autoType: AutoTypeBackend;
  itemId: string;
  item: ItemAutoType;
  onSaved: () => void;
}

/** The item's sequence on this device (TY-2, TY-4); the backend decides what is valid. */
function SequenceEditor({ autoType, itemId, item, onSaved }: EditorProps) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const inputId = useId();
  const [sequence, setSequence] = useState(item.sequence);
  const [invalid, setInvalid] = useState(false);
  const save = (next: string) => {
    autoType.setItem(itemId, next).then(
      () => {
        setInvalid(false);
        notify(t('autotype.sequence.saved'));
        onSaved();
      },
      (error: unknown) => {
        if (errorCode(error) === 'invalid') {
          setInvalid(true);
          return;
        }
        fail(error);
      },
    );
  };
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    save(sequence.trim());
  };
  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-1">
      <Label htmlFor={inputId}>{t('autotype.sequence')}</Label>
      <div className="flex flex-wrap items-center gap-2">
        <Input
          id={inputId}
          type="text"
          spellCheck={false}
          autoComplete="off"
          className="min-w-0 flex-1 font-mono"
          value={sequence}
          aria-invalid={invalid}
          aria-describedby={invalid ? `${inputId}-hint ${inputId}-error` : `${inputId}-hint`}
          onChange={(event) => {
            setSequence(event.target.value);
            setInvalid(false);
          }}
        />
        <Button type="submit" size="sm">
          {t('autotype.sequence.save')}
        </Button>
        {item.custom && (
          <Button
            size="sm"
            onClick={() => {
              save('');
            }}
          >
            {t('autotype.sequence.reset')}
          </Button>
        )}
      </div>
      <p id={`${inputId}-hint`} className="m-0 text-xs text-muted">
        {t('autotype.sequence.hint')}
      </p>
      {invalid && (
        <p id={`${inputId}-error`} role="alert" className="m-0 text-xs text-bad">
          {t('autotype.sequence.invalid')}
        </p>
      )}
    </form>
  );
}

/** The device's Auto-Type switch in the settings (TY-1), with how the consent works and the limits. */
export function AutoTypeSettingsSection() {
  const autoType = useBackend().autoType;
  if (autoType === undefined) {
    return null;
  }
  return <AutoTypeSettingsCard autoType={autoType} />;
}

export function AutoTypeSettingsCard({ autoType }: { autoType: AutoTypeBackend }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const switchId = useId();
  const load = useCallback(() => autoType.getStatus(), [autoType]);
  const { state, reload } = useAsync(load);
  if (state.status === 'ok' && state.data.reason === 'unsupported') {
    return null;
  }
  const toggle = (enabled: boolean) => {
    autoType.setEnabled(enabled).then(() => {
      notify(t(enabled ? 'settings.autotype.on' : 'settings.autotype.off'));
      reload();
    }, fail);
  };
  return (
    <section aria-labelledby="autotype-settings-heading" className="flex max-w-md flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3">
      <h3 id="autotype-settings-heading" className="m-0 text-sm font-semibold">
        {t('settings.autotype')}
      </h3>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <>
          <div className="flex items-center gap-2 text-sm">
            <input
              id={switchId}
              type="checkbox"
              role="switch"
              checked={state.data.enabled}
              onChange={(event) => {
                toggle(event.target.checked);
              }}
            />
            <label htmlFor={switchId} className="font-medium">
              {t('settings.autotype.enabled')}
            </label>
          </div>
          {!state.data.available && <p className="m-0 text-xs text-warn">{t(reasonKey(state.data.reason))}</p>}
        </>
      )}
      <p className="m-0 text-xs text-muted">{t('settings.autotype.hint')}</p>
      <p className="m-0 text-xs text-muted">{t('settings.autotype.consent')}</p>
      <p className="m-0 text-xs text-muted">{t('settings.autotype.limits')}</p>
    </section>
  );
}
