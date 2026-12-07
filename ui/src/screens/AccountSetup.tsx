import { useState, type SubmitEvent } from 'react';
import type { AccountBackend, RecoveryCodesResult, RecoverySheet } from '../backend/account-types';
import { errorCode, type BackendErrorCode } from '../backend/types';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';
import { RecoverySheetView, TypeBackForm } from './RecoverySheet';

/** The fields every setup asks for: server, account, device name. */
function JoinFields({ prefix }: { prefix: string }) {
  const { t } = useI18n();
  return (
    <>
      <Label htmlFor={`${prefix}-server`}>{t('setup.server')}</Label>
      <Input
        id={`${prefix}-server`}
        name="server"
        type="url"
        required
        placeholder="https://vault.example.org"
        autoComplete="off"
        spellCheck={false}
      />
      <Label htmlFor={`${prefix}-handle`}>{t('setup.handle')}</Label>
      <Input id={`${prefix}-handle`} name="handle" required autoComplete="off" spellCheck={false} />
      <Label htmlFor={`${prefix}-device`}>{t('setup.device')}</Label>
      <Input id={`${prefix}-device`} name="device" required maxLength={64} defaultValue={t('setup.device.default')} />
    </>
  );
}

/** The RP ID field (spec/02 RI-1): the default unless the operator named another one. */
function RpIdField({ prefix, hint }: { prefix: string; hint: string }) {
  const { t } = useI18n();
  return (
    <>
      <Label htmlFor={`${prefix}-rpid`}>{t('setup.rpId')}</Label>
      <Input
        id={`${prefix}-rpid`}
        name="rpid"
        placeholder="symbolon.space"
        autoComplete="off"
        spellCheck={false}
        aria-describedby={`${prefix}-rpid-hint`}
      />
      <p id={`${prefix}-rpid-hint`} className="m-0 text-xs text-muted">
        {hint}
      </p>
    </>
  );
}

function Failure({ code }: { code: BackendErrorCode | null }) {
  const { t } = useI18n();
  if (code === null) {
    return null;
  }
  return (
    <p role="alert" className="m-0 text-sm text-bad">
      {t(`error.${code}`)}
    </p>
  );
}

const field = (form: HTMLFormElement, name: string) => (form.elements.namedItem(name) as HTMLInputElement).value;

/**
 * Creates an account (spec/05 §1, the CLI's `symbolon init`): server, account, device name, RP ID and the operator's
 * invite; then the recovery sheet once, and one code typed back. Only then does the account exist; the backend is
 * unlocked afterwards (onDone).
 */
export function CreateAccountFlow({ account, onDone }: { account: AccountBackend; onDone: () => void }) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);
  const [sheet, setSheet] = useState<RecoverySheet | null>(null);
  const [typing, setTyping] = useState(false);
  const [dropped, setDropped] = useState(false);

  const restart = (code: BackendErrorCode | null) => {
    setSheet(null);
    setTyping(false);
    setBusy(false);
    setFailure(code);
  };
  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    setFailure(null);
    setDropped(false);
    account
      .startAccount({
        server: field(form, 'server'),
        handle: field(form, 'handle'),
        deviceName: field(form, 'device'),
        rpId: field(form, 'rpid'),
        invite: field(form, 'invite'),
      })
      .then(setSheet, (error: unknown) => {
        restart(errorCode(error));
      });
  };
  const done = (result: RecoveryCodesResult) => {
    if (result.stored) {
      onDone();
      return;
    }
    restart(null);
    setDropped(true);
  };
  const cancel = () => {
    restart(null);
    void account.cancelSetup();
  };

  // The form stays mounted (hidden) while the sheet is shown, so that its values are there again after a restart.
  return (
    <>
      {sheet !== null && (
        <div className="flex w-full flex-col gap-3 text-left">
          <p className="m-0 text-sm text-muted">{t('recovery.sheet.description')}</p>
          {typing ? (
            <TypeBackForm
              check={(code) => account.confirmAccount(code)}
              onResult={done}
              onFailure={(error) => {
                restart(errorCode(error));
              }}
            />
          ) : (
            <RecoverySheetView sheet={sheet} />
          )}
          <div className="flex justify-end gap-2">
            <Button onClick={cancel}>{t('setup.cancel')}</Button>
            {!typing && (
              <>
                <Button
                  onClick={() => {
                    window.print();
                  }}
                >
                  {t('recovery.sheet.print')}
                </Button>
                <Button
                  variant="primary"
                  onClick={() => {
                    setTyping(true);
                  }}
                >
                  {t('recovery.sheet.next')}
                </Button>
              </>
            )}
          </div>
        </div>
      )}
      <p hidden={sheet !== null} className="m-0 text-sm text-muted">
        {t('setup.create.hint')}
      </p>
      <form hidden={sheet !== null} className="flex w-full flex-col gap-2 text-left" onSubmit={submit}>
        <JoinFields prefix="create" />
        <RpIdField prefix="create" hint={t('setup.rpId.create')} />
        <Label htmlFor="create-invite">{t('setup.invite')}</Label>
        <Input id="create-invite" name="invite" type="password" required autoComplete="off" />
        <Button type="submit" variant="primary" className="mt-2 py-2.5" disabled={busy}>
          {busy ? t('setup.starting') : t('setup.create.submit')}
        </Button>
      </form>
      <Failure code={failure} />
      {dropped && (
        <p role="alert" className="m-0 text-sm text-bad">
          {t('setup.create.dropped')}
        </p>
      )}
    </>
  );
}

/**
 * Recovers the account with a recovery code (spec/05 §4, the CLI's `symbolon recover`): server, account, device name
 * and RP ID; then the account fingerprint to compare with the sheet, then the code. The device joins unconfirmed
 * (read-only until a confirmed device confirms it); the backend is unlocked afterwards (onDone).
 */
export function RecoverFlow({ account, onDone }: { account: AccountBackend; onDone: () => void }) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);
  const [fingerprint, setFingerprint] = useState<string | null>(null);
  const [matches, setMatches] = useState(false);
  const [code, setCode] = useState('');

  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    setFailure(null);
    account
      .startRecovery({
        server: field(form, 'server'),
        handle: field(form, 'handle'),
        deviceName: field(form, 'device'),
        rpId: field(form, 'rpid'),
      })
      .then(
        (check) => {
          setBusy(false);
          setFingerprint(check.fingerprint);
        },
        (error: unknown) => {
          setBusy(false);
          setFailure(errorCode(error));
        },
      );
  };
  const join = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setFailure(null);
    const typed = code;
    setCode('');
    account.finishRecovery(typed).then(onDone, (error: unknown) => {
      const failed = errorCode(error);
      setBusy(false);
      setFailure(failed);
      if (failed !== 'invalid') {
        setFingerprint(null); // the recovery was dropped; start again
        setMatches(false);
      }
    });
  };
  const cancel = () => {
    setFingerprint(null);
    setMatches(false);
    setFailure(null);
    void account.cancelSetup();
  };

  return (
    <>
      {fingerprint !== null && (
        <div className="flex w-full flex-col gap-3 text-left">
          <p className="m-0 text-sm">{t('setup.recover.fingerprint')}</p>
          <p className="m-0 rounded-lg border border-line bg-page px-3 py-2 text-center font-mono text-lg tracking-wider select-all">
            {fingerprint}
          </p>
          {matches ? (
            <form className="flex flex-col gap-2" onSubmit={join}>
              <Label htmlFor="recover-code">{t('setup.recover.code')}</Label>
              {/* autoFocus: the field replaces the question the user just answered */}
              <Input
                id="recover-code"
                autoFocus
                type="password"
                autoComplete="off"
                spellCheck={false}
                value={code}
                disabled={busy}
                onChange={(event) => {
                  setCode(event.target.value);
                }}
              />
              <Button type="submit" variant="primary" disabled={busy || code.trim() === ''}>
                {busy ? t('setup.starting') : t('setup.recover.submit')}
              </Button>
            </form>
          ) : (
            <div className="flex justify-end gap-2">
              <Button variant="danger" onClick={cancel}>
                {t('setup.recover.differs')}
              </Button>
              <Button
                variant="primary"
                onClick={() => {
                  setMatches(true);
                }}
              >
                {t('setup.recover.matches')}
              </Button>
            </div>
          )}
          <Failure code={failure} />
          {matches && <Button onClick={cancel}>{t('setup.cancel')}</Button>}
        </div>
      )}
      <p hidden={fingerprint !== null} className="m-0 text-sm text-muted">
        {t('setup.recover.hint')}
      </p>
      <form hidden={fingerprint !== null} className="flex w-full flex-col gap-2 text-left" onSubmit={submit}>
        <JoinFields prefix="recover" />
        <RpIdField prefix="recover" hint={t('setup.rpId.recover')} />
        <Button type="submit" variant="primary" className="mt-2 py-2.5" disabled={busy}>
          {busy ? t('setup.starting') : t('setup.recover.start')}
        </Button>
      </form>
      {fingerprint === null && <Failure code={failure} />}
    </>
  );
}
