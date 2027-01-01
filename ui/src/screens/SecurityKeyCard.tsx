import { useCallback, useState } from 'react';
import { useBackend } from '../backend/context';
import type { EnrolledKey, SecurityKeyBackend, SecurityKeyStatus } from '../backend/securitykey-types';
import { errorCode } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { useConfirm } from '../components/confirm';
import { IconButton } from '../components/iconbutton';
import { RenameDialog } from '../components/rename';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { useI18n, type I18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { ENROL_TOUCHES, KeyCeremony, REGISTER_TOUCHES } from './KeyCeremony';

/** The security-key unlock of this device in the settings (spec/07 KS-9, KS-11), where the backend has one. */
export function SecurityKeySection() {
  const key = useBackend().securityKey;
  if (key === undefined) {
    return null;
  }
  return <SecurityKeyCard securityKey={key} />;
}

/**
 * The last step of a setup with keys (05 §1.1 step 7), also after every unlock: while a key of this device is not a key to the
 * account yet and was not kept for this device (authorityPending), a dialog registers one after the other. "Later" hides it
 * until the next unlock.
 */
export function KeyAuthorityOffer({ onLater }: { onLater: () => void }) {
  const key = useBackend().securityKey;
  const load = useCallback(() => (key === undefined ? Promise.resolve(null) : key.getSecurityKey()), [key]);
  const { state, reload } = useAsync(load);
  const status = state.status === 'ok' ? state.data : null;
  if (key === undefined || status?.authorityPending !== true) {
    return null;
  }
  return <KeyAuthorityDialog securityKey={key} status={status} only={null} onDone={reload} onClose={onLater} />;
}

/** Whether a key waits for the user's choice: a key to the account, or a lock of this device that only keys open. */
const undecided = (key: EnrolledKey, status: SecurityKeyStatus) => key.canRegister && !key.deviceOnly && !status.keyStoreCopy;

/**
 * Registers a connected key as a key to the account (KS-13a): two touches, the PIN when the key asks. `only` is the key
 * the user picked; null for any key that waits for the choice. Such a key can be kept for this device instead.
 */
function KeyAuthorityDialog({
  securityKey,
  status,
  only,
  onDone,
  onClose,
}: {
  securityKey: SecurityKeyBackend;
  status: SecurityKeyStatus;
  only: EnrolledKey | null;
  onDone: () => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const label = useKeyLabel(status.keys);
  const keys = only === null ? status.keys.filter((key) => undecided(key, status)) : [only];
  const quoted = (some: readonly EnrolledKey[]) => some.map((key) => `„${label(key)}“`).join(t('securityKey.authority.and'));
  const names = quoted(keys);
  // SK-4a: the user accepts a key of unconfirmed origin by going on after the warning.
  const unconfirmed = keys.filter((key) => key.model === '');
  // A ceremony cannot be taken back: the other ways wait until it ends.
  const [busy, setBusy] = useState(false);
  const decline = () => {
    Promise.all(keys.map((key) => securityKey.declineKeyAuthority(key.id))).then(() => {
      notify(t('settings.securityKey.declined', { name: names }));
      onDone();
    }, fail);
  };
  return (
    <Dialog
      open
      onOpenChange={() => {
        if (!busy) {
          onClose();
        }
      }}
    >
      <DialogContent
        title={t('securityKey.authority.title')}
        description={t(keys.length === 1 ? 'securityKey.authority.key' : 'securityKey.authority.keys', { names })}
        className="w-[min(480px,calc(100vw-32px))]"
      >
        <div className="flex flex-col gap-3 px-[18px] py-4 text-sm">
          <p className="m-0 text-muted">{t('securityKey.authority.meaning')}</p>
          {unconfirmed.length > 0 && (
            <p role="note" className="m-0 text-warn">
              {t('securityKey.authority.unconfirmed', { names: quoted(unconfirmed) })}
            </p>
          )}
          <KeyCeremony
            label={t('securityKey.authority.start')}
            touches={REGISTER_TOUCHES}
            primary
            autoFocus
            onBusy={setBusy}
            action={(pin) =>
              securityKey.registerKeyAuthority(
                pin,
                keyDefaultName(keys, t),
                keys.map((key) => key.id),
                unconfirmed.length > 0,
              )
            }
            onDone={() => {
              notify(t('settings.securityKey.register.done'));
              onDone();
            }}
          />
          <div className="flex flex-wrap justify-end gap-2">
            {keys.every((key) => undecided(key, status)) && (
              <Button variant="ghost" disabled={busy} onClick={decline}>
                {t('settings.securityKey.decline')}
              </Button>
            )}
            <DialogClose asChild>
              <Button disabled={busy}>{t('securityKey.offer.later')}</Button>
            </DialogClose>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** The user's name of a key of this device, or its number. */
function useKeyLabel(keys: readonly EnrolledKey[]) {
  const { t } = useI18n();
  return (key: EnrolledKey) => key.name || t('settings.securityKey.key', { number: keys.indexOf(key) + 1 });
}

/** What a key without a name of its own is called in the account: its model, unless the user may connect one of several. */
const keyDefaultName = ([first, ...others]: readonly EnrolledKey[], t: I18n['t']) =>
  (others.every((key) => key.model === first?.model) && first?.model) || t('settings.securityKey.register.default');

/**
 * The keys that unlock this device (KS-9): adds the connected key up to `max` and asks for its name, renames one, removes one after a confirmation, and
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
  const { ask, dialog } = useConfirm();
  // The key whose registration as a key to the account is open.
  const [registering, setRegistering] = useState<string | null>(null);
  const [naming, setNaming] = useState<{ key: EnrolledKey; added: boolean } | null>(null);
  const { keys, keyStoreCopy, max, authorityPending } = status;
  // KS-14b: without the key store's copy the last key is the only way in.
  const lastLocked = keys.length === 1 && !keyStoreCopy;

  const label = useKeyLabel(keys);
  const chosen = keys.find((key) => key.id === registering);
  // A new key becomes a key to the account as well, unless the user keeps it for this device.
  const [deviceOnly, setDeviceOnly] = useState(false);
  const [step, setStep] = useState(ENROL_TOUCHES);
  const [adding, setAdding] = useState(false);

  const remove = (key: EnrolledKey) => {
    const name = label(key);
    const body = t('settings.securityKey.remove.body', { name });
    ask({
      title: t('settings.securityKey.remove.title', { name }),
      // KS-13d, KS-14f: the passkey of the account stays; it goes under "Geräte", on the other devices there.
      body: key.authority ? `${body} ${t('settings.securityKey.remove.authority')}` : body,
      confirm: t('settings.securityKey.remove'),
      onConfirm: () => {
        securityKey.removeSecurityKey(key.id).then(() => {
          notify(t('settings.securityKey.removed'));
          reload();
        }, fail);
      },
    });
  };
  /**
   * Adds the connected key: the lock of this device first (KS-9), then with the same PIN the key to the account (KS-13a) where
   * this device can register one. The lock stays when the second part fails; its row offers the registration again. For a key
   * of unconfirmed origin the dialog asks first (SK-4a), once the key has its name.
   */
  const add = async (pin: string) => {
    setStep(ENROL_TOUCHES);
    await securityKey.enrollSecurityKey(pin);
    let done = t('settings.securityKey.added');
    try {
      const key = await added();
      if (key !== undefined && deviceOnly) {
        await securityKey.declineKeyAuthority(key.id);
      } else if (key?.canRegister === false) {
        done = t('settings.securityKey.addedOnly', { reason: t('settings.securityKey.added.later') });
      } else if (key !== undefined && key.model !== '') {
        setStep(REGISTER_TOUCHES);
        await securityKey.registerKeyAuthority(pin, keyDefaultName([key], t), [key.id], false);
      }
    } catch (error) {
      done = t('settings.securityKey.addedOnly', { reason: t(`error.${errorCode(error)}`) });
    }
    notify(done);
  };
  /** The key that was added since this card was drawn; a registration gives it another id. */
  const added = async () => (await securityKey.getSecurityKey()).keys.find((key) => keys.every((old) => old.id !== key.id));
  // KS-11: the question first, then one of the keys opens the device (touch, PIN) and the copy goes.
  const keysOnly = (start: () => void) => {
    const body = t('settings.securityKey.keysOnly.body');
    ask({
      title: t('settings.securityKey.keysOnly.title'),
      body: keys.length === 1 ? `${body} ${t('settings.securityKey.keysOnly.single')}` : body,
      confirm: t('settings.securityKey.keysOnly.confirm'),
      onConfirm: () => {
        start();
      },
    });
  };

  return (
    <>
      {authorityPending && <p className="m-0 text-xs text-warn">{t('settings.securityKey.pending')}</p>}
      {keys.length > 0 && (
        <ul aria-label={t('settings.securityKey.keys')} className="m-0 flex list-none flex-col gap-1.5 p-0">
          {keys.map((key) => {
            const name = label(key);
            return (
              <li key={key.id} className="flex flex-col gap-1.5 text-sm">
                <span className="flex items-center gap-2">
                  <span className="min-w-0 flex-1">
                    {name}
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
                  </span>
                  <IconButton
                    icon="edit"
                    label={t('rename.label', { name })}
                    onClick={() => {
                      setNaming({ key, added: false });
                    }}
                  />
                  <IconButton
                    icon="trash"
                    tone="bad"
                    label={t('settings.securityKey.removeLabel', { name })}
                    disabled={lastLocked}
                    onClick={() => {
                      remove(key);
                    }}
                  />
                </span>
                {key.canRegister && (
                  <Button
                    size="sm"
                    className="self-start"
                    variant={undecided(key, status) ? 'primary' : 'outline'}
                    aria-label={t('settings.securityKey.registerLabel', { name })}
                    onClick={() => {
                      setRegistering(key.id);
                    }}
                  >
                    {t('settings.securityKey.register')}
                  </Button>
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
        <>
          <KeyCeremony
            label={t(keys.length === 0 ? 'settings.securityKey.enroll' : 'settings.securityKey.enrollMore')}
            touches={step}
            onBusy={setAdding}
            action={add}
            onDone={() => {
              reload();
              added().then((key) => {
                setNaming(key === undefined ? null : { key, added: true });
              }, fail);
            }}
          />
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={deviceOnly}
              disabled={adding}
              onChange={(event) => {
                setDeviceOnly(event.target.checked);
              }}
            />
            {t('settings.securityKey.enroll.deviceOnly')}
          </label>
          <p className="m-0 text-xs text-muted">{t(deviceOnly ? 'setup.method.device.hint' : 'settings.securityKey.enroll.hint')}</p>
        </>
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
      {chosen !== undefined && (
        <KeyAuthorityDialog
          securityKey={securityKey}
          status={status}
          only={chosen}
          onDone={() => {
            setRegistering(null);
            reload();
          }}
          onClose={() => {
            setRegistering(null);
          }}
        />
      )}
      {naming !== null && (
        <RenameDialog
          name={naming.key.name || naming.key.model}
          hint={t(naming.key.authority ? 'rename.hint.account' : 'rename.hint.key')}
          added={naming.added}
          rename={(name) => securityKey.renameSecurityKey(naming.key.id, name).then(reload)}
          onClose={() => {
            setNaming(null);
            const { id, model, canRegister, deviceOnly: kept } = naming.key;
            if (naming.added && model === '' && canRegister && !kept) {
              setRegistering(id);
            }
          }}
        />
      )}
      {dialog}
    </>
  );
}
