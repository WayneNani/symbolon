import { useEffect, useState, type SyntheticEvent } from 'react';
import { useBackend } from '../backend/context';
import { errorCode, type BackendErrorCode } from '../backend/types';
import { Working } from '../components/common';
import { Icon } from '../components/icons';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { Input, Label } from '../components/ui/input';
import { useI18n, type MessageKey } from '../i18n';
import { cn } from '../lib/cn';

/** What each touch of an enrolment is for (spec/07 KS-9, KS-14c). */
export const ENROL_TOUCHES: readonly MessageKey[] = [
  'securityKey.enrol.create',
  'securityKey.enrol.secret',
  'securityKey.enrol.measure',
  'securityKey.enrol.probe',
];

/** What each touch of a registration as a key to the account is for (spec/05 SK-4). */
export const REGISTER_TOUCHES: readonly MessageKey[] = ['securityKey.register.create', 'securityKey.register.secret'];

/**
 * Runs a security-key ceremony (spec/05 SK-5, SK-6): the first attempt sends no PIN; when the key asks for one, a dialog
 * does, and the next attempt sends it. The PIN lives only in that dialog. While the call runs, the screen shows each touch
 * the key waits for, and what it is for where there are several.
 */
export function KeyCeremony({
  label,
  action,
  onDone,
  onBusy,
  autoFocus = false,
  primary = false,
  touches = [],
  working = 'securityKey.working',
  errors = {},
  confirm,
}: {
  label: string;
  action: (pin: string) => Promise<void>;
  onDone?: () => void;
  onBusy?: (busy: boolean) => void;
  autoFocus?: boolean;
  /** The ceremony is the main action of its screen. */
  primary?: boolean;
  /** What each touch is for; none for a ceremony with one. */
  touches?: readonly MessageKey[];
  /** What the app does once the key is done. */
  working?: MessageKey;
  /** Texts of errors that mean something else here. */
  errors?: Partial<Record<BackendErrorCode, MessageKey>>;
  /** Asks before the first attempt (a ConfirmDialog); calls start once the user agreed. */
  confirm?: (start: () => void) => void;
}) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [pin, setPin] = useState<string | null>(null);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);

  const running = (now: boolean) => {
    setBusy(now);
    onBusy?.(now);
  };
  const attempt = (value: string) => {
    running(true);
    setFailure(null);
    setPin(null);
    action(value).then(
      () => {
        running(false);
        onDone?.();
      },
      (error: unknown) => {
        const code = errorCode(error);
        running(false);
        setPin(code === 'pin-required' || code === 'pin-invalid' ? '' : null);
        setFailure(code === 'pin-required' ? null : code);
      },
    );
  };
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    attempt(pin ?? '');
  };
  const problem = failure !== null && (
    <p role="alert" className="m-0 text-sm text-bad">
      {t(errors[failure] ?? `error.${failure}`)}
    </p>
  );

  return (
    <div className="flex w-full flex-col gap-2">
      {busy ? (
        <Touches touches={touches} working={working} />
      ) : (
        <Button
          variant={primary ? 'primary' : 'outline'}
          className="w-full py-2.5"
          autoFocus={autoFocus}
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
          {label}
        </Button>
      )}
      {pin === null && problem}
      {pin !== null && (
        <Dialog
          open
          onOpenChange={() => {
            setPin(null);
            setFailure(null);
          }}
        >
          <DialogContent
            title={t('securityKey.pin')}
            description={t('securityKey.pin.hint')}
            className="w-[min(420px,calc(100vw-32px))]"
          >
            <form className="flex flex-col gap-3 px-[18px] py-4" onSubmit={submit}>
              <Label className="flex flex-col gap-1 text-left">
                {t('securityKey.pin.field')}
                <Input
                  type="password"
                  autoComplete="off"
                  autoFocus
                  value={pin}
                  onChange={(event) => {
                    setPin(event.target.value);
                  }}
                />
              </Label>
              {problem}
              <div className="flex justify-end gap-2">
                <DialogClose asChild>
                  <Button>{t('confirm.cancel')}</Button>
                </DialogClose>
                <Button type="submit" variant="primary" disabled={pin === ''}>
                  {t('securityKey.continue')}
                </Button>
              </div>
            </form>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}

/** The touch the key waits for, as the backend reports it, with the steps of the ceremony. */
function Touches({ touches, working }: { touches: readonly MessageKey[]; working: MessageKey }) {
  const { t } = useI18n();
  const key = useBackend().securityKey;
  // null until the key waits for the first touch.
  const [touch, setTouch] = useState<number | null>(null);
  useEffect(() => key?.onTouch(setTouch), [key]);
  if (touch === 0) {
    return <Working text={t(working)} className="py-3" />;
  }
  const current = touch ?? 0;
  const of = touches.length;
  return (
    <div className="flex flex-col items-center gap-2 rounded-lg border border-line bg-page px-4 py-3 text-sm">
      <span
        className={cn(
          'grid size-14 place-items-center rounded-full bg-accent-soft text-accent',
          current > 0 && 'motion-safe:animate-pulse',
        )}
      >
        <Icon name="key" className="size-7" />
      </span>
      <div role="status" className="text-center">
        <p className="m-0 text-base font-semibold">{t(current === 0 ? 'securityKey.wait' : 'securityKey.touch')}</p>
        {of > 0 && current > 0 && <p className="m-0 text-muted">{t('securityKey.touch.count', { number: current, of })}</p>}
      </div>
      {of > 0 && (
        <ol className="m-0 flex list-none flex-col gap-1.5 self-stretch p-0 text-left">
          {touches.map((step, index) => {
            const number = index + 1;
            return (
              <li
                key={step}
                aria-current={number === current ? 'step' : undefined}
                className={cn('flex items-center gap-2', number === current ? 'font-medium' : 'text-muted')}
              >
                <Step active={number === current}>{number < current ? '✓' : number}</Step>
                {t(step)}
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}

/** The round mark of a step. */
export function Step({ active = false, children }: { active?: boolean; children: string | number }) {
  return (
    <span
      className={cn(
        'grid size-5 shrink-0 place-items-center rounded-full border text-xs',
        active ? 'border-transparent bg-accent text-accent-ink' : 'border-line',
      )}
    >
      {children}
    </span>
  );
}
