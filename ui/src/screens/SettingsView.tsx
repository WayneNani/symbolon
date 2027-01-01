import { useCallback } from 'react';
import { useBackend } from '../backend/context';
import { CLIPBOARD_SECONDS, IDLE_MINUTES, type Settings, type SettingsBackend } from '../backend/settings-types';
import { ErrorState, LoadingState } from '../components/common';
import { useFailure, useToast } from '../components/toast';
import { Label, Select } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { DevicesCard } from './DevicesCard';
import { RecoveryCodesSection } from './RecoveryCodesCard';
import { DeviceConfirmSection } from './DeviceConfirmCard';
import { SecurityKeySection } from './SecurityKeyCard';
import { AutoTypeSettingsSection } from './AutoTypePanel';
import { AccountDeletionSection } from './AccountDeletionCard';
import { EmergencySection } from './EmergencyCard';
import { ExportSection } from './ExportCard';
import { IdPLoginSection } from './IdPLoginCard';

/** The "Einstellungen" view of the sidebar, shown where the backend has settings. */
export function SettingsSection() {
  const settings = useBackend().settings;
  if (settings === undefined) {
    return null;
  }
  return <SettingsView settings={settings} />;
}

/** Device-local settings (OI-75): idle lock, clipboard clearing, breach check, notifications. Every change is stored at once. */
export function SettingsView({ settings }: { settings: SettingsBackend }) {
  const { t } = useI18n();
  const load = useCallback(() => settings.getSettings(), [settings]);
  const { state, reload } = useAsync(load);
  const backend = useBackend();
  // One report for the devices and the recovery codes.
  const report = useAsync(useCallback(() => backend.getSecurityReport(), [backend]));
  return (
    <section aria-labelledby="settings-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <div>
        <h2 id="settings-heading" className="m-0 text-xl font-semibold">
          {t('settings.title')}
        </h2>
        <p className="m-0 text-sm text-muted">{t('settings.hint')}</p>
      </div>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && <Form settings={settings} current={state.data} onSaved={reload} />}
      <IdPLoginSection />
      <DevicesCard settings={settings} report={report} />
      <RecoveryCodesSection report={report} />
      <EmergencySection />
      <ExportSection />
      <DeviceConfirmSection />
      <SecurityKeySection />
      <AutoTypeSettingsSection />
      <AccountDeletionSection />
    </section>
  );
}

function Form({ settings, current, onSaved }: { settings: SettingsBackend; current: Settings; onSaved: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const save = (next: Settings) => {
    settings.setSettings(next).then(() => {
      notify(t('settings.saved'));
      onSaved();
    }, fail);
  };
  return (
    <div className="flex max-w-md flex-col gap-3 rounded-xl border border-line bg-panel px-4 py-3">
      <Label className="flex flex-col gap-1">
        {t('settings.idle')}
        <Select
          value={current.idleLockMinutes}
          onChange={(event) => {
            save({ ...current, idleLockMinutes: Number(event.target.value) });
          }}
        >
          {IDLE_MINUTES.map((m) => (
            <option key={m} value={m}>
              {t('settings.idle.value', { count: m })}
            </option>
          ))}
        </Select>
      </Label>
      <Label className="flex flex-col gap-1">
        {t('settings.clipboard')}
        <Select
          value={current.clipboardSeconds}
          onChange={(event) => {
            save({ ...current, clipboardSeconds: Number(event.target.value) });
          }}
        >
          {CLIPBOARD_SECONDS.map((s) => (
            <option key={s} value={s}>
              {t('settings.clipboard.value', { count: s })}
            </option>
          ))}
        </Select>
      </Label>
      <label className="flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-1"
          checked={current.breachCheck}
          disabled={!current.breachAvailable}
          aria-describedby="breach-hint"
          onChange={() => {
            save({ ...current, breachCheck: !current.breachCheck });
          }}
        />
        <span>
          {t('settings.breach')}
          <span id="breach-hint" className="block text-xs text-muted">
            {current.breachAvailable ? t('settings.breach.hint') : t('settings.breach.unavailable')}
          </span>
        </span>
      </label>
      <label className="flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-1"
          checked={!current.quiet}
          aria-describedby="notifications-hint"
          onChange={() => {
            save({ ...current, quiet: !current.quiet });
          }}
        />
        <span>
          {t('settings.notifications')}
          <span id="notifications-hint" className="block text-xs text-muted">
            {t('settings.notifications.hint')}
          </span>
        </span>
      </label>
    </div>
  );
}
