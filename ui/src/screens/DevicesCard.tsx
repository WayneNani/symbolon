import { useCallback, useState } from 'react';
import { useBackend } from '../backend/context';
import type { SettingsBackend } from '../backend/settings-types';
import type { DeviceView } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { useConfirm } from '../components/confirm';
import { RenameDialog } from '../components/rename';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { AddDevice } from './AddDevice';

/**
 * The account's devices with adding one (05 §3), their names (SH-8a) and their removal (05 §6, OI-73): the backend
 * describes what happens (new account keys,
 * re-keyed vaults, the items the device could read), the user confirms, the backend rotates and revokes.
 */
export function DevicesCard({ settings }: { settings: SettingsBackend }) {
  const { t } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const fail = useFailure();
  const { ask, dialog } = useConfirm();
  const load = useCallback(() => backend.getSecurityReport().then((r) => r.devices), [backend]);
  const { state, reload } = useAsync(load);
  const [renaming, setRenaming] = useState<DeviceView | null>(null);
  const remove = (deviceId: string) => {
    settings.getRemovalPlan(deviceId).then((plan) => {
      const rotate = plan.vaults.filter((v) => v.action === 'rotate').length;
      ask({
        title: t('settings.remove.title', { name: plan.name }),
        // The device to remove could have named itself or another: the name in the account log is the one to go by.
        body: `${plan.registered === '' ? '' : `${t('settings.devices.registered', { name: plan.registered })}. `}${t('settings.remove.body', {
          rotate,
          anchor: plan.vaults.length - rotate,
          orgs: plan.orgs,
          items: plan.items,
        })}`,
        confirm: t('settings.devices.remove'),
        onConfirm: () => {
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
              <span className="min-w-0 flex-1 break-words">
                {d.name}
                {d.registered !== '' && (
                  <span className="block text-xs text-muted">{t('settings.devices.registered', { name: d.registered })}</span>
                )}
              </span>
              <Button
                size="sm"
                aria-label={t('rename.label', { name: d.name })}
                onClick={() => {
                  setRenaming(d);
                }}
              >
                {t('rename.title')}
              </Button>
              {d.current ? (
                <Badge>{t('settings.devices.current')}</Badge>
              ) : (
                <Button
                  size="sm"
                  aria-label={t('settings.devices.removeLabel', { name: d.name })}
                  onClick={() => {
                    remove(d.id);
                  }}
                >
                  {t('settings.devices.remove')}
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      <AddDevice settings={settings} onAdded={reload} />
      {renaming !== null && (
        <RenameDialog
          name={renaming.name}
          hint={t('rename.hint.account')}
          rename={(name) => settings.renameDevice(renaming.id, name).then(reload)}
          onClose={() => {
            setRenaming(null);
          }}
        />
      )}
      {dialog}
    </section>
  );
}
