import { useCallback, useId, useState, type SyntheticEvent } from 'react';
import { useBackend } from '../backend/context';
import { errorCode, type BackendErrorCode, type TPMBackend, type TPMStatus } from '../backend/types';
import { Working } from '../components/common';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

/** The TPM of this computer as a way to protect a new device (spec/07 KS-25), null without one that the app reaches. */
export function useTpm(): { tpm: TPMStatus | null; loading: boolean } {
  const backend = useBackend().tpm;
  const load = useCallback(() => (backend === undefined ? Promise.resolve(null) : backend.getTPM()), [backend]);
  const { state } = useAsync(load);
  const tpm = state.status === 'ok' && state.data?.available === true ? state.data : null;
  return { tpm, loading: state.status === 'loading' };
}

/** The new PIN once it can be sent: long enough (as the core counts it) and typed twice the same; else null. */
export function newPin(tpm: TPMStatus, pin: string, repeat: string): string | null {
  const long = Array.from(pin.normalize('NFC')).length >= tpm.minPin;
  return tpm.problem === null && long && pin === repeat ? pin : null;
}

/** The fields for the new PIN of the TPM, or why the TPM cannot be used now. */
export function TpmFields({
  tpm,
  pin,
  onPin,
  repeat,
  onRepeat,
}: {
  tpm: TPMStatus;
  pin: string;
  onPin: (pin: string) => void;
  repeat: string;
  onRepeat: (pin: string) => void;
}) {
  const { t } = useI18n();
  const id = useId();
  if (tpm.problem !== null) {
    return (
      <p role="alert" className="m-0 text-sm text-warn">
        {t(`error.${tpm.problem}`)}
      </p>
    );
  }
  const differs = repeat !== '' && pin !== repeat;
  return (
    <div className="flex flex-col gap-2">
      {!tpm.limited && <p className="m-0 text-xs text-warn">{t('setup.tpm.weak')}</p>}
      <Label htmlFor={`${id}-pin`}>{t('setup.tpm.pin')}</Label>
      <Input
        id={`${id}-pin`}
        type="password"
        autoComplete="off"
        aria-describedby={`${id}-hint`}
        value={pin}
        onChange={(event) => {
          onPin(event.target.value);
        }}
      />
      <p id={`${id}-hint`} className="m-0 text-xs text-muted">
        {t('setup.tpm.pin.hint', { min: tpm.minPin })}
      </p>
      <Label htmlFor={`${id}-repeat`}>{t('setup.tpm.repeat')}</Label>
      <Input
        id={`${id}-repeat`}
        type="password"
        autoComplete="off"
        value={repeat}
        onChange={(event) => {
          onRepeat(event.target.value);
        }}
      />
      {differs && (
        <p role="status" className="m-0 text-xs text-bad">
          {t('setup.tpm.differs')}
        </p>
      )}
    </div>
  );
}

/** Unlocks with the PIN of the TPM (spec/07 KS-25). A wrong one says how many more the chip takes. */
export function TpmUnlock({
  tpm,
  onUnlocked,
  onFailure,
}: {
  tpm: TPMBackend;
  onUnlocked: () => void;
  onFailure: (code: BackendErrorCode) => void;
}) {
  const { t, tp } = useI18n();
  const id = useId();
  const [pin, setPin] = useState('');
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    setBusy(true);
    setProblem(null);
    tpm.unlockWithPIN(pin).then(onUnlocked, async (error: unknown) => {
      const code = errorCode(error);
      const left = code === 'tpm-pin' ? await tpm.getTPM().catch(() => null) : null;
      setPin('');
      setBusy(false);
      const wrong = left?.problem === null ? tp('lock.tpm.wrong', left.attemptsLeft) : t(`error.${code}`);
      setProblem(left?.problem === 'tpm-locked' ? t('error.tpm-locked') : wrong);
      onFailure(code);
    });
  };
  if (busy) {
    return <Working text={t('lock.unlocking')} className="mt-2" />;
  }
  return (
    <form className="mt-2 flex w-full flex-col gap-2 text-left" onSubmit={submit}>
      <Label htmlFor={id}>{t('lock.tpm.pin')}</Label>
      {/* autoFocus: the main action on this screen */}
      <Input
        id={id}
        type="password"
        autoComplete="off"
        autoFocus
        value={pin}
        onChange={(event) => {
          setPin(event.target.value);
        }}
      />
      {problem !== null && (
        <p role="alert" className="m-0 text-sm text-bad">
          {problem}
        </p>
      )}
      <Button type="submit" variant="primary" className="w-full py-2.5" disabled={pin === ''}>
        {t('lock.tpm.unlock')}
      </Button>
    </form>
  );
}
