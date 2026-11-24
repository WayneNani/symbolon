import { useCallback, useId, useState, type SyntheticEvent } from 'react';
import { useBackend } from '../backend/context';
import type { IconBackend, IconSettings } from '../backend/icon-types';
import { errorCode } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

const OFF: IconSettings = { enabled: false, service: '' };

const PRIVACY = [
  'icons.privacy.host',
  'icons.privacy.internal',
  'icons.privacy.account',
  'icons.privacy.when',
  'icons.privacy.policy',
  'icons.privacy.off',
] as const;

/** The "Website-Icons" view of the sidebar, shown where the backend has icons. */
export function IconSettingsSection({ onChanged }: { onChanged: () => void }) {
  const icons = useBackend().icons;
  if (icons === undefined) {
    return null;
  }
  return <IconSettingsView icons={icons} onChanged={onChanged} />;
}

/** The device's icon setting (spec/19 IC-5): switch and the icon service's origin, with what the service learns. */
export function IconSettingsView({ icons, onChanged }: { icons: IconBackend; onChanged: () => void }) {
  const { t } = useI18n();
  const load = useCallback(() => icons.getSettings(), [icons]);
  const { state, reload } = useAsync(load);
  return (
    <section aria-labelledby="icons-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <div>
        <h2 id="icons-heading" className="m-0 text-xl font-semibold">
          {t('icons.title')}
        </h2>
        <p className="m-0 text-sm text-muted">{t('icons.hint')}</p>
      </div>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <IconForm
          key={`${String(state.data.enabled)} ${state.data.service}`}
          icons={icons}
          settings={state.data}
          onSaved={() => {
            reload();
            onChanged();
          }}
        />
      )}
      <div className="rounded-xl border border-line bg-panel px-4 py-3 text-sm">
        <h3 className="m-0 text-sm font-semibold">{t('icons.privacy.title')}</h3>
        <ul className="m-0 mt-1 flex list-disc flex-col gap-1 pl-5 text-muted">
          {PRIVACY.map((key) => (
            <li key={key}>{t(key)}</li>
          ))}
        </ul>
      </div>
    </section>
  );
}

function IconForm({ icons, settings, onSaved }: { icons: IconBackend; settings: IconSettings; onSaved: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const switchId = useId();
  const serviceId = useId();
  const [enabled, setEnabled] = useState(settings.enabled);
  const [service, setService] = useState(settings.service);
  const [saving, setSaving] = useState(false);
  const [invalid, setInvalid] = useState(false);

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    setSaving(true);
    setInvalid(false);
    icons.setSettings(enabled ? { enabled, service: service.trim() } : OFF).then(
      () => {
        setSaving(false);
        notify(t(enabled ? 'icons.saved.on' : 'icons.saved.off'));
        onSaved();
      },
      (error: unknown) => {
        setSaving(false);
        if (errorCode(error) === 'invalid') {
          setInvalid(true);
          return;
        }
        fail(error);
      },
    );
  };

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-3 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
      <div className="flex items-center gap-2">
        <input
          id={switchId}
          type="checkbox"
          role="switch"
          checked={enabled}
          onChange={(event) => {
            setEnabled(event.target.checked);
          }}
        />
        <label htmlFor={switchId} className="font-medium">
          {t('icons.enabled')}
        </label>
      </div>
      <div className="flex flex-col gap-1">
        <Label htmlFor={serviceId}>{t('icons.service')}</Label>
        <Input
          id={serviceId}
          type="text"
          inputMode="url"
          spellCheck={false}
          autoComplete="off"
          placeholder="https://icons.example.org"
          disabled={!enabled}
          value={service}
          aria-invalid={invalid}
          aria-describedby={invalid ? `${serviceId}-hint ${serviceId}-error` : `${serviceId}-hint`}
          onChange={(event) => {
            setService(event.target.value);
          }}
        />
        <p id={`${serviceId}-hint`} className="m-0 text-xs text-muted">
          {t('icons.service.hint')}
        </p>
        {invalid && (
          <p id={`${serviceId}-error`} role="alert" className="m-0 text-xs text-bad">
            {t('icons.error.invalid')}
          </p>
        )}
      </div>
      <div>
        <Button type="submit" variant="primary" disabled={saving}>
          {t('icons.save')}
        </Button>
      </div>
    </form>
  );
}
