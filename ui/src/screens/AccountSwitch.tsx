import { useCallback } from 'react';
import { useBackend } from '../backend/context';
import type { AccountChoice } from '../backend/types';
import { useConfirm } from '../components/confirm';
import { useFailure } from '../components/toast';
import { Button } from '../components/ui/button';
import { Label, Select } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useRestart } from '../lib/restart';
import { useAsync } from '../lib/useAsync';

const NONE: AccountChoice[] = [];

/**
 * Which account of this installation the lock screen or the setup is about: with the account of somebody in need (spec/12
 * EA-24) there are several. It asks the backend itself, because opening such an account locks the app before it is done.
 */
export function AccountSwitch() {
  const { t } = useI18n();
  const backend = useBackend();
  const fail = useFailure();
  const restart = useRestart();
  const { ask, dialog } = useConfirm();
  const { state } = useAsync(useCallback(() => backend.getSetup(), [backend]));
  const accounts = state.status === 'ok' ? state.data.accounts : NONE;
  if (accounts.length === 0) {
    return null;
  }
  const settle = (change: Promise<void> | undefined) => {
    change?.then(() => restart?.(), fail);
  };
  const current = accounts.find((a) => a.current);
  return (
    <div className="flex w-full flex-col items-start gap-1">
      <Label className="flex w-full flex-col gap-1 text-left">
        {t('lock.accounts')}
        <Select
          value={current?.id ?? ''}
          onChange={(event) => {
            settle(backend.emergency?.switchAccount(event.target.value));
          }}
        >
          {!accounts.some((a) => a.id === '') && <option value="">{t('lock.accounts.new')}</option>}
          {accounts.map((a) => (
            <option key={a.id} value={a.id}>
              {a.id === '' ? t('lock.accounts.own', { name: a.handle }) : a.handle}
            </option>
          ))}
        </Select>
      </Label>
      {current !== undefined && current.id !== '' && (
        <Button
          size="sm"
          onClick={() => {
            const name = current.handle;
            ask({
              title: t('lock.accounts.remove.title', { name }),
              body: t('lock.accounts.remove.body', { name }),
              confirm: t('lock.accounts.remove.confirm'),
              onConfirm: () => {
                settle(backend.emergency?.removeAccount(current.id));
              },
            });
          }}
        >
          {t('lock.accounts.remove')}
        </Button>
      )}
      {dialog}
    </div>
  );
}
