import { useCallback, useState } from 'react';
import { useBackend } from '../backend/context';
import type { SettingsBackend } from '../backend/settings-types';
import { ErrorState, LoadingState } from '../components/common';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

/**
 * The account's devices with their removal (05 §6, OI-73): the backend describes what happens (new account keys,
 * re-keyed vaults, the items the device could read), the user confirms, the backend rotates and revokes.
 */
export function DevicesCard({ settings }: { settings: SettingsBackend }) {
  const { t } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const fail = useFailure();
  const [confirm, setConfirm] = useState<ConfirmRequest | null>(null);
  const load = useCallback(() => backend.getSecurityReport().then((r) => r.devices), [backend]);
  const { state, reload } = useAsync(load);
  const ask = (deviceId: string) => {
    settings.getRemovalPlan(deviceId).then((plan) => {
      const rotate = plan.vaults.filter((v) => v.action === 'rotate').length;
      setConfirm({
        title: t('settings.remove.title', { name: plan.name }),
        body: t('settings.remove.body', {
          rotate,
          anchor: plan.vaults.length - rotate,
          orgs: plan.orgs,
          items: plan.items,
        }),
        confirm: t('settings.devices.remove'),
        onConfirm: () => {
          setConfirm(null);
          settings.removeDevice(deviceId).then(() => {
            notify(t('settings.devices.removed', { name: plan.name }));
            reload();
          }, fail);
        },
      });
    }, fail);
  };
  return (
    <section aria-labelledby="devices-heading" className="flex max-w-md flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3">
      <h3 id="devices-heading" className="m-0 text-sm font-semibold">
        {t('settings.devices')}
      </h3>
      <p className="m-0 text-xs text-muted">{t('settings.devices.hint')}</p>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <ul className="m-0 flex list-none flex-col gap-1 p-0">
          {state.data.map((d) => (
            <li key={d.id} className="flex items-center gap-2 text-sm">
              <span className="min-w-0 flex-1 break-words">{d.name}</span>
              {d.current ? (
                <Badge>{t('settings.devices.current')}</Badge>
              ) : (
                <Button
                  size="sm"
                  aria-label={t('settings.devices.removeLabel', { name: d.name })}
                  onClick={() => {
                    ask(d.id);
                  }}
                >
                  {t('settings.devices.remove')}
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      <ConfirmDialog
        request={confirm}
        onCancel={() => {
          setConfirm(null);
        }}
      />
    </section>
  );
}
