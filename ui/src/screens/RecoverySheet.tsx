import { useState, type SyntheticEvent } from 'react';
import type { RecoveryCodesResult, RecoverySheet } from '../backend/account-types';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';

/**
 * The recovery sheet (spec/05 RC-K2) as the CLI prints it: the codes, server, account, account fingerprint and the
 * pinned RP ID. It is marked for printing: the print stylesheet (index.css) prints only this element.
 */
export function RecoverySheetView({ sheet }: { sheet: RecoverySheet }) {
  const { t } = useI18n();
  return (
    <div data-print-sheet="" className="flex flex-col gap-3">
      <p className="m-0 hidden text-base font-semibold print:block">{t('recovery.sheet.title')}</p>
      <p className="m-0 hidden text-sm print:block">{t('recovery.sheet.description')}</p>
      <ol aria-label={t('recovery.sheet.codes')} className="m-0 grid list-decimal grid-cols-2 gap-x-8 gap-y-1 pl-6 font-mono text-sm">
        {sheet.codes.map((code) => (
          <li key={code} className="select-all">
            {code}
          </li>
        ))}
      </ol>
      <dl className="m-0 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
        <dt className="text-muted">{t('recovery.sheet.server')}</dt>
        <dd className="m-0 break-all">{sheet.server}</dd>
        <dt className="text-muted">{t('recovery.sheet.account')}</dt>
        <dd className="m-0 break-all">{sheet.handle}</dd>
        <dt className="text-muted">{t('recovery.sheet.fingerprint')}</dt>
        <dd className="m-0 font-mono">{sheet.fingerprint}</dd>
        <dt className="text-muted">{t('recovery.sheet.rpId')}</dt>
        <dd className="m-0 break-all font-mono">{sheet.rpId}</dd>
      </dl>
      <p className="m-0 text-xs text-muted">{t('recovery.sheet.rpIdHint')}</p>
    </div>
  );
}

/**
 * Asks for one code of the sheet back (spec/05 CD-3). The typed code lives only in this field and is cleared after
 * every attempt; `check` decides, `onWrong` gets the attempts left.
 */
export function TypeBackForm({
  check,
  onResult,
  onFailure,
}: {
  check: (code: string) => Promise<RecoveryCodesResult>;
  onResult: (result: RecoveryCodesResult) => void;
  onFailure: (error: unknown) => void;
}) {
  const { t, tp } = useI18n();
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [left, setLeft] = useState<number | null>(null);
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    setBusy(true);
    const typed = code;
    setCode('');
    check(typed).then(
      (result) => {
        setBusy(false);
        if (!result.stored && result.attemptsLeft > 0) {
          setLeft(result.attemptsLeft);
          return;
        }
        onResult(result);
      },
      (error: unknown) => {
        setBusy(false);
        onFailure(error);
      },
    );
  };
  return (
    <form className="flex flex-col gap-2" onSubmit={submit}>
      <Label className="flex flex-col gap-1 text-left">
        {t('recovery.typeBack.label')}
        {/* autoFocus: the field replaces the sheet the user just confirmed */}
        <Input
          autoFocus
          autoComplete="off"
          spellCheck={false}
          value={code}
          disabled={busy}
          aria-describedby="type-back-hint"
          className="font-mono"
          onChange={(event) => {
            setCode(event.target.value);
          }}
        />
      </Label>
      <p id="type-back-hint" className="m-0 text-xs text-muted">
        {t('recovery.typeBack.hint')}
      </p>
      {left !== null && (
        <p role="alert" className="m-0 text-sm text-bad">
          {tp('recovery.typeBack.wrong', left)}
        </p>
      )}
      <Button type="submit" variant="primary" disabled={busy || code.trim() === ''}>
        {busy ? t('recovery.busy') : t('recovery.typeBack.submit')}
      </Button>
    </form>
  );
}
