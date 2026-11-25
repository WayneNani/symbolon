import { useCallback } from 'react';
import { useBackend } from '../backend/context';
import type { SecurityKeyBackend } from '../backend/securitykey-types';
import { ErrorState, LoadingState } from '../components/common';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { KeyCeremony } from './KeyCeremony';

/** The security-key unlock of this device in the settings (spec/07 KS-9, KS-11), where the backend has one. */
export function SecurityKeySection() {
  const key = useBackend().securityKey;
  if (key === undefined) {
    return null;
  }
  return <SecurityKeyCard securityKey={key} />;
}

/** Enrols the connected security key or removes the enrolment; the key store's prompt keeps working either way. */
export function SecurityKeyCard({ securityKey }: { securityKey: SecurityKeyBackend }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const load = useCallback(() => securityKey.getSecurityKey(), [securityKey]);
  const { state, reload } = useAsync(load);
  if (state.status === 'ok' && !state.data.available) {
    return null;
  }
  return (
    <section aria-labelledby="security-key-heading" className="flex max-w-md flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3">
      <h3 id="security-key-heading" className="m-0 text-sm font-semibold">
        {t('settings.securityKey')}
      </h3>
      <p className="m-0 text-xs text-muted">{t('settings.securityKey.hint')}</p>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && state.data.enrolled && (
        <div className="flex items-center gap-2 text-sm">
          <span className="min-w-0 flex-1">{t('settings.securityKey.enrolled')}</span>
          <Button
            size="sm"
            onClick={() => {
              securityKey.removeSecurityKey().then(() => {
                notify(t('settings.securityKey.removed'));
                reload();
              }, fail);
            }}
          >
            {t('settings.securityKey.remove')}
          </Button>
        </div>
      )}
      {state.status === 'ok' && !state.data.enrolled && (
        <KeyCeremony
          label={t('settings.securityKey.enroll')}
          action={(pin) => securityKey.enrollSecurityKey(pin)}
          onDone={() => {
            notify(t('settings.securityKey.added'));
            reload();
          }}
        />
      )}
    </section>
  );
}
