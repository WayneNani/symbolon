import { useId, useState, type ReactNode } from 'react';
import { errorCode, type BackendErrorCode } from '../backend/types';
import { useI18n, type MessageKey } from '../i18n';
import { cn } from '../lib/cn';
import { useFailure } from './toast';
import { Button } from './ui/button';
import { Dialog, DialogClose, DialogContent } from './ui/dialog';
import { Input, Label } from './ui/input';

/** What is wrong with the PIN just typed. */
const PIN_ERRORS: ReadonlySet<BackendErrorCode> = new Set<BackendErrorCode>(['pin-invalid', 'tpm-pin', 'tpm-locked']);

interface FormDialogProps {
  title: string;
  description: string;
  /** Label of the button that sends the form. */
  submit: string;
  /** The button takes something away. */
  danger?: boolean;
  /** Label of the button that closes the dialog; "Abbrechen" without one, null for no such button. */
  cancel?: string | null;
  /** Shown while a security key works; without one it asks for the touch. */
  waiting?: string;
  /** False while the form cannot be sent. */
  ready?: boolean;
  /**
   * Sends the form; on success the caller closes the dialog or shows the next step. pin is "" until the backend asks for that
   * of a security key ("pin-required") or the TPM ("tpm-pin-required"): the dialog then has a field for it, which every
   * attempt clears.
   */
  send: (pin: string) => Promise<void>;
  /** The text for an error the user can correct in the form; null shows it as a toast. */
  explain?: (code: BackendErrorCode) => string | null;
  onClose: () => void;
  children?: ReactNode;
}

/** A dialog with a form that is sent once at a time. What was wrong with the last attempt goes away with the next change. */
export function FormDialog({ title, description, submit, danger = false, cancel, waiting, ready = true, send, explain, onClose, children }: FormDialogProps) {
  const { t } = useI18n();
  const fail = useFailure();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [pin, setPin] = useState<string | null>(null);
  const [pinLabel, setPinLabel] = useState<MessageKey>('securityKey.pin');
  return (
    <Dialog open onOpenChange={onClose}>
      <DialogContent title={title} description={description} className="w-[min(480px,calc(100vw-32px))]">
        <form
          noValidate
          className="flex flex-col gap-3 overflow-y-auto px-[18px] py-4 text-sm"
          onChange={() => {
            setProblem(null);
          }}
          onSubmit={(event) => {
            event.preventDefault();
            setBusy(true);
            send(pin ?? '')
              .catch((error: unknown) => {
                const code = errorCode(error);
                const required = code === 'pin-required' || code === 'tpm-pin-required';
                const asked = required || code === 'pin-invalid';
                setPin(asked || pin !== null ? '' : null);
                if (required) {
                  setPinLabel(code === 'pin-required' ? 'securityKey.pin' : 'lock.tpm.pin');
                  return;
                }
                const text = PIN_ERRORS.has(code) ? t(`error.${code}`) : (explain?.(code) ?? null);
                if (text === null) {
                  fail(error);
                }
                setProblem(text);
              })
              .finally(() => {
                setBusy(false);
              });
          }}
        >
          {children}
          {pin !== null && <TextField label={t(pinLabel)} type="password" value={pin} onChange={setPin} />}
          {problem !== null && (
            <p role="alert" className="m-0 text-bad">
              {problem}
            </p>
          )}
          <div className="flex justify-end gap-2">
            {cancel !== null && (
              <DialogClose asChild>
                <Button>{cancel ?? t('confirm.cancel')}</Button>
              </DialogClose>
            )}
            <Button type="submit" variant={danger ? 'danger' : 'primary'} disabled={busy || !ready || pin === ''}>
              {busy && pin !== null ? (waiting ?? t('securityKey.touch')) : submit}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

interface TextFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  type?: 'text' | 'password' | 'datetime-local';
  mono?: boolean;
}

/** A labelled line of text in a form. */
export function TextField({ label, value, onChange, type = 'text', mono = false }: TextFieldProps) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        type={type}
        autoComplete="off"
        spellCheck={false}
        className={mono ? 'font-mono' : undefined}
        value={value}
        onChange={(event) => {
          onChange(event.target.value);
        }}
      />
    </div>
  );
}

interface ChoiceProps {
  /** One name for the choices of a group. */
  name: string;
  checked: boolean;
  title: string;
  hint: string;
  onChoose: () => void;
}

/** One of several ways to go on, with what it means. */
export function Choice({ name, checked, title, hint, onChoose }: ChoiceProps) {
  const id = useId();
  return (
    <label className={cn('flex gap-2.5 rounded-xl border px-3 py-2', checked ? 'border-accent bg-accent-soft' : 'border-line')}>
      <input type="radio" name={name} checked={checked} aria-labelledby={`${id}-title`} aria-describedby={id} onChange={onChoose} />
      <span>
        <b id={`${id}-title`}>{title}</b>
        <span id={id} className="block text-xs text-muted">
          {hint}
        </span>
      </span>
    </label>
  );
}
