import { useCallback, useState } from 'react';
import { useBackend } from '../backend/context';
import type { SecurityKeyBackend, SecurityKeyStatus } from '../backend/securitykey-types';
import { ErrorState, LoadingState } from '../components/common';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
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

/** A short model hint from a key's AAGUID: its first 8 hex digits, nothing for an unknown or hidden model. */
function modelOf(aaguid: string): string | null {
  return aaguid === '' || /^0+$/.test(aaguid) ? null : aaguid.slice(0, 8);
}

/**
 * The keys that unlock this device (KS-9): adds the connected key up to `max`, removes one after a confirmation, and
 * deletes the key store's copy on request once a key opened the device (KS-11, KS-14d). Without that copy the last
 * key stays (KS-14b).
 */
export function SecurityKeyCard({ securityKey }: { securityKey: SecurityKeyBackend }) {
  const { t } = useI18n();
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
      {state.status === 'ok' && <SecurityKeyList securityKey={securityKey} status={state.data} reload={reload} />}
    </section>
  );
}

function SecurityKeyList({
  securityKey,
  status,
  reload,
}: {
  securityKey: SecurityKeyBackend;
  status: SecurityKeyStatus;
  reload: () => void;
}) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [confirm, setConfirm] = useState<ConfirmRequest | null>(null);
  const { keys, keyStoreCopy, max } = status;
  // KS-14b: without the key store's copy the last key is the only way in.
  const lastLocked = keys.length === 1 && !keyStoreCopy;

  const remove = (id: string, number: number) => {
    setConfirm({
      title: t('settings.securityKey.remove.title', { number }),
      body: t('settings.securityKey.remove.body', { number }),
      confirm: t('settings.securityKey.remove'),
      onConfirm: () => {
        setConfirm(null);
        securityKey.removeSecurityKey(id).then(() => {
          notify(t('settings.securityKey.removed'));
          reload();
        }, fail);
      },
    });
  };
  // KS-11: the question first, then one of the keys opens the device (touch, PIN) and the copy goes.
  const keysOnly = (start: () => void) => {
    const body = t('settings.securityKey.keysOnly.body');
    setConfirm({
      title: t('settings.securityKey.keysOnly.title'),
      body: keys.length === 1 ? `${body} ${t('settings.securityKey.keysOnly.single')}` : body,
      confirm: t('settings.securityKey.keysOnly.confirm'),
      onConfirm: () => {
        setConfirm(null);
        start();
      },
    });
  };

  return (
    <>
      {keys.length > 0 && (
        <ul aria-label={t('settings.securityKey.keys')} className="m-0 flex list-none flex-col gap-1.5 p-0">
          {keys.map((key, index) => {
            const number = index + 1;
            const model = modelOf(key.aaguid);
            return (
              <li key={key.id} className="flex items-center gap-2 text-sm">
                <span className="min-w-0 flex-1">
                  {t('settings.securityKey.key', { number })}
                  {model !== null && (
                    <span className="ml-2 font-mono text-xs text-muted">{t('settings.securityKey.model', { model })}</span>
                  )}
                  {key.unchecked && <span className="block text-xs text-warn">{t('settings.securityKey.unchecked')}</span>}
                </span>
                <Button
                  size="sm"
                  aria-label={t('settings.securityKey.removeLabel', { number })}
                  disabled={lastLocked}
                  onClick={() => {
                    remove(key.id, number);
                  }}
                >
                  {t('settings.securityKey.remove')}
                </Button>
              </li>
            );
          })}
        </ul>
      )}
      {keys.length === 1 &&
        // Only without the copy is the one key the only way in; with it a lost key costs nothing.
        (keyStoreCopy ? (
          <p className="m-0 text-xs text-muted">{t('settings.securityKey.secondTip')}</p>
        ) : (
          <p className="m-0 text-xs text-warn">{t('settings.securityKey.single')}</p>
        ))}
      {keys.length < max ? (
        <KeyCeremony
          label={t(keys.length === 0 ? 'settings.securityKey.enroll' : 'settings.securityKey.enrollMore')}
          touch={t('settings.securityKey.enrollTouch')}
          action={(pin) => securityKey.enrollSecurityKey(pin)}
          onDone={() => {
            notify(t('settings.securityKey.added'));
            reload();
          }}
        />
      ) : (
        <p className="m-0 text-xs text-muted">{t('settings.securityKey.full', { max })}</p>
      )}
      {keys.length > 0 &&
        (keyStoreCopy ? (
          <KeyCeremony
            label={t('settings.securityKey.keysOnly')}
            confirm={keysOnly}
            action={(pin) => securityKey.removeKeyStoreCopy(pin)}
            onDone={() => {
              notify(t('settings.securityKey.keysOnly.done'));
              reload();
            }}
          />
        ) : (
          <p className="m-0 text-xs text-muted">{t('settings.securityKey.keysOnly.active')}</p>
        ))}
      <ConfirmDialog
        request={confirm}
        onCancel={() => {
          setConfirm(null);
        }}
      />
    </>
  );
}
