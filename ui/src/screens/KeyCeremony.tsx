import { useState, type SyntheticEvent } from 'react';
import { errorCode, type BackendErrorCode } from '../backend/types';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';

/**
 * Runs a security-key ceremony (spec/05 SK-5, SK-6): the first attempt sends no PIN; when the key asks for one, a PIN
 * field appears and the next attempt sends it. While the call runs the user is asked to touch the key. The PIN lives
 * only in this field and is cleared after every attempt.
 */
export function KeyCeremony({
  label,
  action,
  onDone,
  autoFocus = false,
  primary = false,
  touch,
  confirm,
}: {
  label: string;
  action: (pin: string) => Promise<void>;
  onDone: () => void;
  autoFocus?: boolean;
  /** The ceremony is the main action of its screen. */
  primary?: boolean;
  /** What the user is asked while the call runs, e.g. how often to touch; default a single touch. */
  touch?: string;
  /** Asks before the first attempt (a ConfirmDialog); calls start once the user agreed. */
  confirm?: (start: () => void) => void;
}) {
  const { t } = useI18n();
  const touching = touch ?? t('securityKey.touch');
  const [busy, setBusy] = useState(false);
  const [askPin, setAskPin] = useState(false);
  const [pin, setPin] = useState('');
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);

  const attempt = (value: string) => {
    setBusy(true);
    setFailure(null);
    setPin('');
    action(value).then(
      () => {
        setBusy(false);
        setAskPin(false);
        onDone();
      },
      (error: unknown) => {
        const code = errorCode(error);
        setBusy(false);
        if (code === 'pin-required') {
          setAskPin(true);
          return;
        }
        if (code === 'pin-invalid') {
          setAskPin(true);
        }
        setFailure(code);
      },
    );
  };
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    attempt(pin);
  };

  return (
    <div className="flex w-full flex-col gap-2">
      {askPin ? (
        <form className="flex flex-col gap-2" onSubmit={submit}>
          <Label className="flex flex-col gap-1 text-left">
            {t('securityKey.pin')}
            {/* autoFocus: the PIN field replaces the button the user just pressed */}
            <Input
              type="password"
              autoComplete="off"
              autoFocus
              value={pin}
              disabled={busy}
              onChange={(event) => {
                setPin(event.target.value);
              }}
            />
          </Label>
          <Button type="submit" variant="primary" disabled={busy || pin === ''}>
            {busy ? touching : t('securityKey.continue')}
          </Button>
        </form>
      ) : (
        <Button
          variant={primary ? 'primary' : 'outline'}
          className="w-full py-2.5"
          autoFocus={autoFocus}
          disabled={busy}
          onClick={() => {
            const start = () => {
              attempt('');
            };
            if (confirm === undefined) {
              start();
            } else {
              confirm(start);
            }
          }}
        >
          {busy ? touching : label}
        </Button>
      )}
      {failure !== null && (
        <p role="alert" className="m-0 text-sm text-bad">
          {t(`error.${failure}`)}
        </p>
      )}
    </div>
  );
}
