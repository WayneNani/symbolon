import { useState } from 'react';
import type { AccountBackend, KeySetup, SetupKey } from '../backend/account-types';
import { errorCode, type BackendErrorCode } from '../backend/types';
import { RenameDialog } from '../components/rename';
import { Button } from '../components/ui/button';
import { useI18n, type MessageKey } from '../i18n';
import { ENROL_TOUCHES, KeyCeremony } from './KeyCeremony';

/** How the new device joins: a new account (spec/05 §1), pairing (§3), recovery (§4) or a sign-in with a key (SK-7). */
export type JoinMode = 'create' | 'pair' | 'recover' | 'signin';

/** "key": a security key as lock and key to the account; "device": a security key as lock of this device only. */
export type Method = 'key' | 'device' | 'system';

const KEY_HINTS: Record<JoinMode, MessageKey> = {
  create: 'setup.method.key.hint',
  pair: 'setup.method.key.hint.pair',
  recover: 'setup.method.key.hint.recover',
  // As after a recovery: the device joins unconfirmed, and its keys become keys to the account once it is confirmed.
  signin: 'setup.method.key.hint.recover',
};

/** What the chosen way means for a device that joins this way (05 §1.1 step 1, its last paragraph). */
export function methodHint(method: Method, mode: JoinMode): MessageKey {
  return method === 'key' ? KEY_HINTS[mode] : method === 'device' ? 'setup.method.device.hint' : 'setup.method.system.hint';
}

/** The label of "continue" with more than one key: what comes after the keys. */
const CONTINUE: Record<JoinMode, MessageKey> = {
  create: 'setup.key.continue',
  pair: 'setup.key.continue.pair',
  recover: 'setup.key.continue.recover',
  signin: 'setup.key.continue.signin',
};

/**
 * The keys of a new device (spec/05 §1.1 steps 2–4, 07 KS-14b, KS-14c), before it joins: anchors the connected key
 * (four touches), asks for its name, lists the keys with their origin (05 SK-4a), asks for a second key at once and says
 * what the device will register. A key whose origin is not confirmed waits for the user's choice: use it anyway or
 * remove it. "Continue" runs onFinish: a new account is created locally and shows its recovery sheet, a pairing shows
 * its code, a recovery asks for its code (mode). A sign-in with a key (05 SK-7) first takes one touch of a key that is a
 * passkey of the account; its failures show here, and "back" returns to the keys. deviceOnly: the user chose "protect
 * only this device" (step 1).
 */
export function KeySetupStep({
  account,
  setup,
  mode,
  deviceOnly,
  onSetup,
  onFinish,
  onCancel,
}: {
  account: AccountBackend;
  setup: KeySetup;
  mode: JoinMode;
  deviceOnly: boolean;
  onSetup: (setup: KeySetup) => void;
  /** pin: the PIN of the sign-in with a key (mode "signin"), "" otherwise. */
  onFinish: (pin: string) => Promise<void>;
  onCancel: () => void;
}) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);
  // The sign-in with a key (mode "signin") follows the keys of this device.
  const [signing, setSigning] = useState(false);
  // The unconfirmed keys the user chose to use anyway (SK-4a); UI state only, the backend anchored them already.
  const [accepted, setAccepted] = useState<ReadonlySet<string>>(new Set());
  const [naming, setNaming] = useState<{ key: SetupKey; added: boolean } | null>(null);
  const { keys, max, storage } = setup;
  const undecided = keys.some((key) => !key.confirmed && !accepted.has(key.id));
  const label = (key: SetupKey) => key.name || t('settings.securityKey.key', { number: keys.indexOf(key) + 1 });

  const run = <T,>(call: () => Promise<T>, done: (value: T) => void) => {
    setBusy(true);
    setFailure(null);
    call().then(
      (value) => {
        setBusy(false);
        done(value);
      },
      (error: unknown) => {
        setBusy(false);
        setFailure(errorCode(error));
      },
    );
  };
  const enroll = (pin: string) =>
    account.enrollSetupKey(pin).then((next) => {
      const key = next.keys.find((k) => keys.every((old) => old.id !== k.id));
      setNaming(key === undefined ? null : { key, added: true });
      onSetup(next);
    });
  const finish = () => {
    if (mode === 'signin') {
      setFailure(null);
      setSigning(true);
      return;
    }
    run(() => onFinish(''), () => undefined);
  };
  const part = mode === 'signin' && (
    <p className="m-0 text-xs font-medium text-muted">{t(signing ? 'setup.signin.part.signin' : 'setup.signin.part.protect')}</p>
  );

  if (signing) {
    return (
      <div className="flex w-full flex-col gap-3 text-left">
        {part}
        <p className="m-0 text-sm text-muted">{t('setup.signin.touch')}</p>
        <KeyCeremony
          label={t('setup.signin.submit')}
          action={onFinish}
          onBusy={setBusy}
          errors={{ 'security-key-unknown': 'setup.signin.unknown' }}
          autoFocus
          primary
        />
        <div className="flex justify-end gap-2">
          <Button
            disabled={busy}
            onClick={() => {
              setSigning(false);
            }}
          >
            {t('setup.signin.back')}
          </Button>
          <Button disabled={busy} onClick={onCancel}>
            {t('setup.cancel')}
          </Button>
        </div>
      </div>
    );
  }

  const enrollLabel =
    keys.length === 0 ? 'setup.key.enroll' : keys.length === 1 ? 'setup.key.enrollSecond' : 'setup.key.enrollMore';
  return (
    <div className="flex w-full flex-col gap-3 text-left">
      {part}
      <p className="m-0 text-sm font-medium">
        {t('setup.method.chosen', { method: t(deviceOnly ? 'setup.method.device' : 'setup.method.key') })}
      </p>
      <p className="m-0 text-sm text-muted">{t(methodHint(deviceOnly ? 'device' : 'key', mode))}</p>
      {keys.length === 0 && !busy && (
        <ol className="m-0 list-decimal space-y-1.5 pl-5 text-sm">
          <li>{t('setup.key.steps.pin')}</li>
          <li>{t('setup.key.steps.touches')}</li>
          {mode === 'signin' && <li>{t('setup.key.steps.signin')}</li>}
        </ol>
      )}
      {keys.length > 0 && (
        <ul aria-label={t('setup.key.keys')} className="m-0 flex list-none flex-col gap-2 p-0">
          {keys.map((key) => {
            const name = label(key);
            const open = !key.confirmed && !accepted.has(key.id);
            return (
              <li key={key.id} className="flex flex-col gap-1.5 text-sm">
                <span className="flex items-center gap-2">
                  <span className="min-w-0 flex-1">
                    {name}
                    <span className="ml-2 text-xs text-muted">
                      {key.confirmed
                        ? t('settings.securityKey.model', { model: key.model })
                        : t('settings.securityKey.unconfirmed')}
                    </span>
                    {!key.confirmed && !open && <span className="ml-2 text-xs text-warn">{t('setup.key.accepted')}</span>}
                  </span>
                  <Button
                    size="sm"
                    aria-label={t('rename.label', { name })}
                    disabled={busy}
                    onClick={() => {
                      setNaming({ key, added: false });
                    }}
                  >
                    {t('rename.title')}
                  </Button>
                  <Button
                    size="sm"
                    aria-label={t('settings.securityKey.removeLabel', { name })}
                    disabled={busy}
                    onClick={() => {
                      run(() => account.removeSetupKey(key.id), onSetup);
                    }}
                  >
                    {t('settings.securityKey.remove')}
                  </Button>
                </span>
                {open && (
                  <span className="flex flex-col gap-1.5 rounded-lg border border-line bg-warn-soft px-3 py-2">
                    <span className="text-xs text-warn">{t('setup.key.unconfirmed.warning', { name })}</span>
                    <Button
                      size="sm"
                      className="self-start"
                      aria-label={t('setup.key.acceptLabel', { name })}
                      disabled={busy}
                      onClick={() => {
                        setAccepted((previous) => new Set(previous).add(key.id));
                      }}
                    >
                      {t('setup.key.accept')}
                    </Button>
                  </span>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {keys.length > 0 && (
        <p className={storage === 'hardware' ? 'm-0 text-xs text-muted' : 'm-0 text-xs text-warn'}>
          {t(`setup.key.storage.${storage}`)}
        </p>
      )}
      {!undecided &&
        (keys.length < max ? (
          <div className="flex flex-col gap-2">
            {keys.length === 1 && <p className="m-0 text-sm font-medium">{t('setup.key.second')}</p>}
            <KeyCeremony
              label={t(enrollLabel)}
              action={enroll}
              onBusy={setBusy}
              touches={ENROL_TOUCHES}
              primary={keys.length === 0}
            />
          </div>
        ) : (
          <p className="m-0 text-xs text-muted">{t('settings.securityKey.full', { max })}</p>
        ))}
      {keys.length === 1 && <p className="m-0 text-xs text-warn">{t('setup.key.single')}</p>}
      {failure !== null && (
        <p role="alert" className="m-0 text-sm text-bad">
          {t(`error.${failure}`)}
        </p>
      )}
      <div className="flex justify-end gap-2">
        <Button disabled={busy} onClick={onCancel}>
          {t('setup.cancel')}
        </Button>
        {keys.length > 0 && !undecided && (
          <Button variant="primary" disabled={busy} onClick={finish}>
            {t(keys.length === 1 ? 'setup.key.continueSingle' : CONTINUE[mode])}
          </Button>
        )}
      </div>
      {naming !== null && (
        <RenameDialog
          name={naming.key.name || naming.key.model}
          hint={t('rename.hint.key')}
          added={naming.added}
          rename={(name) => account.nameSetupKey(naming.key.id, name).then(onSetup)}
          onClose={() => {
            setNaming(null);
          }}
        />
      )}
    </div>
  );
}
