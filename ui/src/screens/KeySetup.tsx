import { useEffect, useRef, useState, type SyntheticEvent } from 'react';
import type { AccountBackend, KeySetup } from '../backend/account-types';
import { errorCode, type BackendErrorCode } from '../backend/types';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n, type MessageKey } from '../i18n';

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
 * (the PIN once, four touches), lists the keys with their origin (05 SK-4a), asks for a second key at once and says
 * what the device will register. A key whose origin is not confirmed waits for the user's choice: use it anyway or
 * remove it. "Continue" runs onFinish: a new account is created locally and shows its recovery sheet, a pairing shows
 * its code, a recovery asks for its code (mode). A sign-in with a key (05 SK-7) asks for the PIN of the key that is a
 * passkey of the account first and passes it to onFinish (one touch); its failures show here, and "back" returns to the
 * keys. deviceOnly: the user chose "protect only this device" (step 1).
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
  const [pin, setPin] = useState('');
  const [busy, setBusy] = useState<'enroll' | 'other' | null>(null);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);
  // The sign-in with a key (mode "signin") asks for the PIN of the key that signs in.
  const [signing, setSigning] = useState(false);
  // The unconfirmed keys the user chose to use anyway (SK-4a); UI state only, the backend anchored them already.
  const [accepted, setAccepted] = useState<ReadonlySet<string>>(new Set());
  const pinField = useRef<HTMLInputElement>(null);
  // Counts the PIN refusals: after each one the field gets the focus once it is enabled again.
  const [askPin, setAskPin] = useState(0);
  useEffect(() => {
    if (askPin > 0) {
      pinField.current?.focus();
    }
  }, [askPin]);
  const { keys, max, storage } = setup;
  const undecided = keys.some((key) => !key.confirmed && !accepted.has(key.id));

  const run = <T,>(kind: 'enroll' | 'other', call: () => Promise<T>, done: (value: T) => void) => {
    setBusy(kind);
    setFailure(null);
    call().then(
      (value) => {
        setBusy(null);
        done(value);
      },
      (error: unknown) => {
        const code = errorCode(error);
        setBusy(null);
        setFailure(code);
        if (code === 'pin-required' || code === 'pin-invalid') {
          setAskPin((n) => n + 1);
        }
      },
    );
  };
  const enroll = (event: SyntheticEvent) => {
    event.preventDefault();
    const typed = pin;
    setPin(''); // the PIN lives only in this field and is cleared after every attempt
    run('enroll', () => account.enrollSetupKey(typed), onSetup);
  };
  const remove = (id: string) => {
    run('other', () => account.removeSetupKey(id), onSetup);
  };
  const finish = () => {
    if (mode === 'signin') {
      setFailure(null);
      setSigning(true);
      return;
    }
    run('other', () => onFinish(''), () => undefined);
  };
  const signIn = (event: SyntheticEvent) => {
    event.preventDefault();
    const typed = pin;
    setPin('');
    run('enroll', () => onFinish(typed), () => undefined);
  };

  if (signing) {
    return (
      <div className="flex w-full flex-col gap-3 text-left">
        <p className="m-0 text-sm text-muted">{t('setup.signin.touch')}</p>
        <form className="flex flex-col gap-2" onSubmit={signIn}>
          <Label htmlFor="setup-signin-pin">{t('setup.signin.pin')}</Label>
          {/* autoFocus: the field replaces the keys the user just finished */}
          <Input
            id="setup-signin-pin"
            ref={pinField}
            autoFocus
            type="password"
            autoComplete="off"
            value={pin}
            disabled={busy !== null}
            aria-describedby="setup-signin-pin-hint"
            onChange={(event) => {
              setPin(event.target.value);
            }}
          />
          <p id="setup-signin-pin-hint" className="m-0 text-xs text-muted">
            {t('setup.key.pin.hint')}
          </p>
          <Button type="submit" variant="primary" className="py-2.5" disabled={busy !== null}>
            {busy === null ? t('setup.signin.submit') : t('setup.signin.touching')}
          </Button>
        </form>
        {failure !== null && (
          <p role="alert" className="m-0 text-sm text-bad">
            {t(failure === 'security-key-unknown' ? 'setup.signin.unknown' : `error.${failure}`)}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button
            disabled={busy !== null}
            onClick={() => {
              setFailure(null);
              setSigning(false);
            }}
          >
            {t('setup.signin.back')}
          </Button>
          <Button disabled={busy !== null} onClick={onCancel}>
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
      <p className="m-0 text-sm font-medium">
        {t('setup.method.chosen', { method: t(deviceOnly ? 'setup.method.device' : 'setup.method.key') })}
      </p>
      <p className="m-0 text-sm text-muted">{t(methodHint(deviceOnly ? 'device' : 'key', mode))}</p>
      {keys.length > 0 && (
        <ul aria-label={t('setup.key.keys')} className="m-0 flex list-none flex-col gap-2 p-0">
          {keys.map((key, index) => {
            const number = index + 1;
            const open = !key.confirmed && !accepted.has(key.id);
            return (
              <li key={key.id} className="flex flex-col gap-1.5 text-sm">
                <span className="flex items-center gap-2">
                  <span className="min-w-0 flex-1">
                    {t('settings.securityKey.key', { number })}
                    <span className="ml-2 text-xs text-muted">
                      {key.confirmed
                        ? t('settings.securityKey.model', { model: key.model })
                        : t('settings.securityKey.unconfirmed')}
                    </span>
                    {!key.confirmed && !open && <span className="ml-2 text-xs text-warn">{t('setup.key.accepted')}</span>}
                  </span>
                  <Button
                    size="sm"
                    aria-label={t('settings.securityKey.removeLabel', { number })}
                    disabled={busy !== null}
                    onClick={() => {
                      remove(key.id);
                    }}
                  >
                    {t('settings.securityKey.remove')}
                  </Button>
                </span>
                {open && (
                  <span className="flex flex-col gap-1.5 rounded-lg border border-line bg-warn-soft px-3 py-2">
                    <span className="text-xs text-warn">{t('setup.key.unconfirmed.warning', { number })}</span>
                    <Button
                      size="sm"
                      className="self-start"
                      aria-label={t('setup.key.acceptLabel', { number })}
                      disabled={busy !== null}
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
          <form className="flex flex-col gap-2" onSubmit={enroll}>
            {keys.length === 1 && <p className="m-0 text-sm font-medium">{t('setup.key.second')}</p>}
            <Label htmlFor="setup-key-pin">{t('setup.key.pin')}</Label>
            <Input
              id="setup-key-pin"
              ref={pinField}
              type="password"
              autoComplete="off"
              value={pin}
              disabled={busy !== null}
              aria-describedby="setup-key-pin-hint"
              onChange={(event) => {
                setPin(event.target.value);
              }}
            />
            <p id="setup-key-pin-hint" className="m-0 text-xs text-muted">
              {t('setup.key.pin.hint')}
            </p>
            <Button
              type="submit"
              variant={keys.length === 0 ? 'primary' : 'outline'}
              className="py-2.5"
              disabled={busy !== null}
            >
              {busy === 'enroll' ? t('settings.securityKey.enrollTouch') : t(enrollLabel)}
            </Button>
          </form>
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
        <Button disabled={busy === 'enroll'} onClick={onCancel}>
          {t('setup.cancel')}
        </Button>
        {keys.length > 0 && !undecided && (
          <Button variant="primary" disabled={busy !== null} onClick={finish}>
            {t(keys.length === 1 ? 'setup.key.continueSingle' : CONTINUE[mode])}
          </Button>
        )}
      </div>
    </div>
  );
}
