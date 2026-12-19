import { useCallback, useState, type SubmitEvent } from 'react';
import type { AccountBackend, AccountRequest, KeySetup, RecoveryCodesResult, RecoverySheet } from '../backend/account-types';
import type { SecurityKeyBackend } from '../backend/securitykey-types';
import { errorCode, type BackendErrorCode } from '../backend/types';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { KeySetupStep } from './KeySetup';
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

/** "key": a security key as lock and key to the account; "device": a security key as lock of this device only. */
type Method = 'key' | 'device' | 'system';

/**
 * The ways to protect the new device (spec/07 KS-14g, 05 §1.1 step 1): a security key first and preselected where the
 * app reaches keys, with "protect only this device" as an equal choice next to it, then the system's key store where
 * there is one. The page names the chosen way and what it means.
 */
function MethodChoice({
  keys,
  system,
  method,
  onChange,
}: {
  keys: boolean;
  system: boolean;
  method: Method;
  onChange: (method: Method) => void;
}) {
  const { t } = useI18n();
  if (!keys) {
    // Without a key store the keys are the only way (KS-14g); until their status is known nothing is offered.
    return system ? <p className="m-0 mt-2 text-sm text-muted">{t('setup.method.systemOnly')}</p> : null;
  }
  const options: readonly Method[] = system ? ['key', 'device', 'system'] : ['key', 'device'];
  return (
    <fieldset className="m-0 mt-2 flex flex-col gap-1.5 border-0 p-0">
      <legend className="mb-1 p-0 text-xs font-medium text-muted">{t('setup.method')}</legend>
      {options.map((m) => (
        <label key={m} className="flex items-center gap-2 text-sm">
          <input
            type="radio"
            name="method"
            value={m}
            checked={method === m}
            onChange={() => {
              onChange(m);
            }}
          />
          {t(`setup.method.${m}`)}
        </label>
      ))}
      <p className="m-0 text-xs text-muted">{t(`setup.method.${method}.hint`)}</p>
    </fieldset>
  );
}

/**
 * Creates an account (spec/05 §1, the CLI's `symbolon init`): server, account, device name, RP ID and the operator's
 * invite, and the way that protects the device (07 KS-14g). With a security key the keys are anchored first
 * (05 §1.1, KeySetupStep); then the recovery sheet once, and one code typed back. Only then does the account exist;
 * the backend is unlocked afterwards (onDone). A setup with keys that is stored but did not reach the server
 * ("unavailable", "setup-refused") says so and goes on to the lock screen (onDone as well). Without a key store
 * (keyStore false) only the ways with a security key are offered.
 */
export function CreateAccountFlow({
  account,
  securityKey,
  keyStore = true,
  onDone,
}: {
  account: AccountBackend;
  securityKey?: SecurityKeyBackend | undefined;
  keyStore?: boolean;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);
  const [sheet, setSheet] = useState<RecoverySheet | null>(null);
  const [typing, setTyping] = useState(false);
  const [dropped, setDropped] = useState(false);
  const [chosen, setChosen] = useState<Method | null>(null);
  const [keySetup, setKeySetup] = useState<KeySetup | null>(null);
  const [stored, setStored] = useState<'unavailable' | 'setup-refused' | null>(null);
  const load = useCallback(
    () => (securityKey === undefined ? Promise.resolve(false) : securityKey.getSecurityKey().then((s) => s.available)),
    [securityKey],
  );
  const { state } = useAsync(load);
  const keys = state.status === 'ok' && state.data;
  // KS-14g: the key is preselected where the app reaches keys; the user's choice wins.
  const method: Method = keys ? (chosen ?? 'key') : 'system';
  const byKey = method !== 'system';

  const restart = (code: BackendErrorCode | null) => {
    setSheet(null);
    setTyping(false);
    setBusy(false);
    setKeySetup(null);
    setFailure(code);
  };
  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    setFailure(null);
    setDropped(false);
    const request: AccountRequest = {
      server: field(form, 'server'),
      handle: field(form, 'handle'),
      deviceName: field(form, 'device'),
      rpId: field(form, 'rpid'),
      invite: field(form, 'invite'),
    };
    const failed = (error: unknown) => {
      restart(errorCode(error));
    };
    if (byKey) {
      account.beginKeySetup(request, method === 'device').then((setup) => {
        setBusy(false);
        setKeySetup(setup);
      }, failed);
      return;
    }
    account.startAccount(request).then(setSheet, failed);
  };
  const done = (result: RecoveryCodesResult) => {
    if (result.stored) {
      onDone();
      return;
    }
    restart(null);
    setDropped(true);
  };
  const confirmFailed = (error: unknown) => {
    const code = errorCode(error);
    // 05 §1.1 step 6: the device is stored, only the server step is missing; the lock screen goes on from here.
    if (keySetup !== null && (code === 'unavailable' || code === 'setup-refused')) {
      setStored(code);
      return;
    }
    restart(code);
  };
  const cancel = () => {
    restart(null);
    void account.cancelSetup();
  };

  if (stored !== null) {
    return (
      <div className="flex w-full flex-col gap-3 text-left">
        <p role="alert" className="m-0 text-sm text-warn">
          {t(stored === 'unavailable' ? 'setup.key.unavailable' : 'setup.key.refused')}
        </p>
        <Button variant="primary" className="self-end" autoFocus onClick={onDone}>
          {t('setup.key.toLock')}
        </Button>
      </div>
    );
  }

  const formHidden = sheet !== null || keySetup !== null;
  // The form stays mounted (hidden) while the keys or the sheet are shown, so that its values are there again after a
  // restart.
  return (
    <>
      {sheet !== null && (
        <div className="flex w-full flex-col gap-3 text-left">
          <p className="m-0 text-sm text-muted">{t('recovery.sheet.description')}</p>
          {typing ? (
            <TypeBackForm check={(code) => account.confirmAccount(code)} onResult={done} onFailure={confirmFailed} />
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
      {sheet === null && keySetup !== null && (
        <KeySetupStep
          account={account}
          setup={keySetup}
          deviceOnly={method === 'device'}
          onSetup={setKeySetup}
          onSheet={setSheet}
          onCancel={cancel}
        />
      )}
      <p hidden={formHidden} className="m-0 text-sm text-muted">
        {t('setup.create.hint')}
      </p>
      <form hidden={formHidden} className="flex w-full flex-col gap-2 text-left" onSubmit={submit}>
        <JoinFields prefix="create" />
        <RpIdField prefix="create" hint={t('setup.rpId.create')} />
        <Label htmlFor="create-invite">{t('setup.invite')}</Label>
        <Input id="create-invite" name="invite" type="password" required autoComplete="off" />
        <MethodChoice keys={keys} system={keyStore} method={method} onChange={setChosen} />
        <Button type="submit" variant="primary" className="mt-2 py-2.5" disabled={busy || (!keyStore && !keys)}>
          {busy ? t('setup.starting') : t(byKey ? 'setup.key.submit' : 'setup.create.submit')}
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
