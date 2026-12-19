import { useCallback, useState } from 'react';
import { useBackend } from '../backend/context';
import type { EnrolledKey, SecurityKeyBackend, SecurityKeyStatus } from '../backend/securitykey-types';
import { BackendError } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
import { Icon } from '../components/icons';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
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

/**
 * The offer of 05 §1.1 step 7 after the setup and every unlock: while a key of this device is not a key to the
 * account yet and was not kept for this device (authorityPending), a line leads to the settings, where each key is
 * registered (or kept). "Later" hides it until the next unlock.
 */
export function KeyAuthorityOffer({ onOpen, onLater }: { onOpen: () => void; onLater: () => void }) {
  const { t } = useI18n();
  const key = useBackend().securityKey;
  const load = useCallback(
    () => (key === undefined ? Promise.resolve(false) : key.getSecurityKey().then((status) => status.authorityPending)),
    [key],
  );
  const { state } = useAsync(load);
  if (state.status !== 'ok' || !state.data) {
    return null;
  }
  return (
    <div className="flex items-center gap-2.5 bg-accent-soft px-[22px] py-2 text-[13px] text-ink">
      <Icon name="key" />
      <p className="m-0 min-w-0 flex-1">{t('securityKey.offer')}</p>
      <Button size="sm" variant="primary" onClick={onOpen}>
        {t('securityKey.offer.open')}
      </Button>
      <Button size="sm" variant="ghost" onClick={onLater}>
        {t('securityKey.offer.later')}
      </Button>
    </div>
  );
}

/**
 * The keys that unlock this device (KS-9): adds the connected key up to `max`, removes one after a confirmation, and
 * deletes the key store's copy on request once a key opened the device (KS-11, KS-14d). Without that copy the last
 * key stays (KS-14b). A key can become a key to the account (a passkey authority, 05 §1.1 step 7, KS-13a) or, on a
 * device that only keys open, stay a lock of this device only (KS-14f).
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
  // The key whose registration as a key to the account is open (one at a time).
  const [registering, setRegistering] = useState<string | null>(null);
  const { keys, keyStoreCopy, max, authorityPending } = status;
  // KS-14b: without the key store's copy the last key is the only way in.
  const lastLocked = keys.length === 1 && !keyStoreCopy;

  const remove = (key: EnrolledKey, number: number) => {
    const body = t('settings.securityKey.remove.body', { number });
    setConfirm({
      title: t('settings.securityKey.remove.title', { number }),
      // KS-13d, KS-14f: the passkey of the account stays; it goes under "Geräte", on the other devices there.
      body: key.authority ? `${body} ${t('settings.securityKey.remove.authority')}` : body,
      confirm: t('settings.securityKey.remove'),
      onConfirm: () => {
        setConfirm(null);
        securityKey.removeSecurityKey(key.id).then(() => {
          notify(t('settings.securityKey.removed'));
          reload();
        }, fail);
      },
    });
  };
  const decline = (id: string, number: number) => {
    securityKey.declineKeyAuthority(id).then(() => {
      notify(t('settings.securityKey.declined', { number }));
      reload();
    }, fail);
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
      {authorityPending && <p className="m-0 text-xs text-warn">{t('settings.securityKey.pending')}</p>}
      {keys.length > 0 && (
        <ul aria-label={t('settings.securityKey.keys')} className="m-0 flex list-none flex-col gap-1.5 p-0">
          {keys.map((key, index) => {
            const number = index + 1;
            // The offer of step 7 stops for a key kept for this device; only a device that only keys open gets it.
            const declinable = key.canRegister && !key.deviceOnly && !keyStoreCopy;
            return (
              <li key={key.id} className="flex flex-col gap-1.5 text-sm">
                <span className="flex items-center gap-2">
                  <span className="min-w-0 flex-1">
                    {t('settings.securityKey.key', { number })}
                    {key.authority && (
                      <Badge tone="accent" className="ml-2">
                        {t('settings.securityKey.authority')}
                      </Badge>
                    )}
                    {key.deviceOnly && !key.authority && (
                      <Badge className="ml-2">{t('settings.securityKey.deviceOnly')}</Badge>
                    )}
                    {key.model !== '' && (
                      <span className="ml-2 text-xs text-muted">{t('settings.securityKey.model', { model: key.model })}</span>
                    )}
                    {key.model === '' && key.aaguid !== '' && (
                      <span className="ml-2 text-xs text-muted">{t('settings.securityKey.unconfirmed')}</span>
                    )}
                    {key.unchecked && <span className="block text-xs text-warn">{t('settings.securityKey.unchecked')}</span>}
                  </span>
                  <Button
                    size="sm"
                    aria-label={t('settings.securityKey.removeLabel', { number })}
                    disabled={lastLocked}
                    onClick={() => {
                      remove(key, number);
                    }}
                  >
                    {t('settings.securityKey.remove')}
                  </Button>
                </span>
                {key.canRegister && registering !== key.id && (
                  <span className="flex flex-wrap gap-2">
                    <Button
                      size="sm"
                      variant={declinable ? 'primary' : 'outline'}
                      aria-label={t('settings.securityKey.registerLabel', { number })}
                      disabled={registering !== null}
                      onClick={() => {
                        setRegistering(key.id);
                      }}
                    >
                      {t('settings.securityKey.register')}
                    </Button>
                    {declinable && (
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label={t('settings.securityKey.declineLabel', { number })}
                        disabled={registering !== null}
                        onClick={() => {
                          decline(key.id, number);
                        }}
                      >
                        {t('settings.securityKey.decline')}
                      </Button>
                    )}
                  </span>
                )}
                {registering === key.id && (
                  <RegisterAuthority
                    securityKey={securityKey}
                    number={number}
                    proposed={key.model !== '' ? key.model : t('settings.securityKey.register.default')}
                    onDone={() => {
                      setRegistering(null);
                      notify(t('settings.securityKey.register.done'));
                      reload();
                    }}
                    onCancel={() => {
                      setRegistering(null);
                    }}
                  />
                )}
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

/**
 * Registers the connected key as a key to the account (05 §1.1 step 7, KS-13a): the passkey's name in the account
 * (the model proposed), then a key ceremony with two touches and the PIN the key asks for. The backend registers the
 * one connected key, so the hint asks for this key alone.
 */
function RegisterAuthority({
  securityKey,
  number,
  proposed,
  onDone,
  onCancel,
}: {
  securityKey: SecurityKeyBackend;
  number: number;
  proposed: string;
  onDone: () => void;
  onCancel: () => void;
}) {
  const { t } = useI18n();
  const [name, setName] = useState(proposed);
  const id = `register-key-${String(number)}`;
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-page px-3 py-2">
      <p className="m-0 text-xs text-muted">{t('settings.securityKey.register.hint', { number })}</p>
      <Label htmlFor={id}>{t('settings.securityKey.register.name')}</Label>
      <Input
        id={id}
        autoComplete="off"
        maxLength={64}
        value={name}
        onChange={(event) => {
          setName(event.target.value);
        }}
      />
      <KeyCeremony
        label={t('settings.securityKey.register.start')}
        touch={t('settings.securityKey.register.touch')}
        primary
        action={(pin) =>
          name.trim() === ''
            ? Promise.reject(new BackendError('invalid'))
            : securityKey.registerKeyAuthority(pin, name.trim())
        }
        onDone={onDone}
      />
      <Button size="sm" className="self-end" onClick={onCancel}>
        {t('setup.cancel')}
      </Button>
    </div>
  );
}
