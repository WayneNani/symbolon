import { useCallback, useState, type SubmitEvent } from 'react';
import type {
  AccountBackend,
  AccountRequest,
  KeySetup,
  RecoveryCodesResult,
  RecoveryRequest,
  RecoverySheet,
} from '../backend/account-types';
import type { SecurityKeyBackend } from '../backend/securitykey-types';
import {
  BackendError,
  errorCode,
  type BackendErrorCode,
  type PairingRequest,
  type TPMStatus,
  type VaultBackend,
} from '../backend/types';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { KeySetupStep, methodHint, type JoinMode, type Method } from './KeySetup';
import { RecoverySheetView, TypeBackForm } from './RecoverySheet';
import { newPin, TpmFields } from './TpmPin';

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

/** What the setup can protect the new device with (spec/07 KS-14g); securityKey undefined: the app reaches no keys. */
interface Protection {
  securityKey: SecurityKeyBackend | undefined;
  /** The system has a key store. */
  keyStore: boolean;
  /** The TPM of this computer, null without one. */
  tpm: TPMStatus | null;
}

/**
 * The ways that protect the new device, in the order of spec/07 KS-14g, and the chosen one: the first until the user picks
 * another. byKey: security keys follow; ready: the form can be sent; tpmPin: the new PIN for the TPM, if that is the way.
 */
function useMethod({ securityKey, keyStore, tpm }: Protection) {
  const [chosen, setChosen] = useState<Method | null>(null);
  const [pin, setPin] = useState('');
  const [repeat, setRepeat] = useState('');
  const load = useCallback(
    () => (securityKey === undefined ? Promise.resolve(false) : securityKey.getSecurityKey().then((s) => s.available)),
    [securityKey],
  );
  const { state } = useAsync(load);
  const options: Method[] = state.status === 'ok' && state.data ? ['key', 'device'] : [];
  if (keyStore) {
    options.push('system');
  }
  if (tpm !== null) {
    options.push('tpm');
  }
  const method = chosen ?? options[0] ?? 'system';
  const tpmPin = tpm !== null && method === 'tpm' ? newPin(tpm, pin, repeat) : null;
  return {
    options,
    method,
    setChosen,
    byKey: method === 'key' || method === 'device',
    ready: options.length > 0 && (method !== 'tpm' || tpmPin !== null),
    tpmPin: tpmPin ?? undefined,
    tpm,
    pin,
    setPin,
    repeat,
    setRepeat,
  };
}

/**
 * The ways to protect the new device (spec/07 KS-14g, 05 §1.1 step 1 and its last paragraph): a security key first and
 * preselected where the app reaches keys, with "protect only this device" as an equal choice next to it, then the
 * system's key store and the TPM where there is one. The page names the chosen way and what it means for this way of joining.
 */
function MethodChoice({ way, mode }: { way: ReturnType<typeof useMethod>; mode: JoinMode }) {
  const { t } = useI18n();
  const { options, method, tpm } = way;
  if (options.length === 0) {
    return null; // the status of the keys is not known yet
  }
  if (options.length === 1 && method === 'system') {
    return <p className="m-0 mt-2 text-sm text-muted">{t('setup.method.systemOnly')}</p>;
  }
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
              way.setChosen(m);
            }}
          />
          {t(`setup.method.${m}`)}
        </label>
      ))}
      <p className="m-0 text-xs text-muted">{t(methodHint(method, mode))}</p>
      {method === 'tpm' && tpm !== null && (
        <TpmFields tpm={tpm} pin={way.pin} onPin={way.setPin} repeat={way.repeat} onRepeat={way.setRepeat} />
      )}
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
  keyStore,
  tpm,
  onDone,
}: Protection & {
  account: AccountBackend;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);
  const [sheet, setSheet] = useState<RecoverySheet | null>(null);
  const [typing, setTyping] = useState(false);
  const [dropped, setDropped] = useState(false);
  const [keySetup, setKeySetup] = useState<KeySetup | null>(null);
  const [stored, setStored] = useState<'unavailable' | 'setup-refused' | null>(null);
  const way = useMethod({ securityKey, keyStore, tpm });
  const { byKey, method, tpmPin } = way;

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
      ...(tpmPin !== undefined && { tpmPin }),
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
          mode="create"
          deviceOnly={method === 'device'}
          onSetup={setKeySetup}
          onFinish={() => account.finishKeySetup().then(setSheet)}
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
        <MethodChoice way={way} mode="create" />
        <Button type="submit" variant="primary" className="mt-2 py-2.5" disabled={busy || !way.ready}>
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
 * Pairs this installation with a device of the account (spec/05 §3): server, account and device name, and the way that
 * protects the device (07 KS-14g). With the key store the backend starts the rendezvous at once; with a security key
 * (05 §1.1 last paragraph) the RP ID is asked for too and the keys are anchored first (KeySetupStep), then the
 * rendezvous starts. Either way the code goes to onCode (SetupScreen shows it and waits for the other device). failure
 * is kept by the caller, so that a failed wait shows here as well. Without account maintenance (account undefined)
 * only the key store is offered; without a key store (keyStore false) only the ways with a security key.
 */
export function PairFlow({
  backend,
  account,
  securityKey,
  keyStore,
  tpm,
  failure,
  onFailure,
  onCode,
}: Protection & {
  backend: Pick<VaultBackend, 'startPairing'>;
  account: AccountBackend | undefined;
  failure: BackendErrorCode | null;
  onFailure: (code: BackendErrorCode | null) => void;
  onCode: (code: string) => void;
}) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [keySetup, setKeySetup] = useState<KeySetup | null>(null);
  // Keys need the account maintenance (enrollSetupKey); without it the app pairs with the key store only.
  const way = useMethod({ securityKey: account === undefined ? undefined : securityKey, keyStore, tpm });
  const { byKey, method, tpmPin } = way;

  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    onFailure(null);
    // The RP ID only matters with keys: their anchors need it before the device joins; the key store's pairing takes
    // it from the other device.
    const request: PairingRequest = {
      server: field(form, 'server'),
      handle: field(form, 'handle'),
      deviceName: field(form, 'device'),
      rpId: byKey ? field(form, 'rpid') : '',
      ...(tpmPin !== undefined && { tpmPin }),
    };
    const failed = (error: unknown) => {
      setBusy(false);
      onFailure(errorCode(error));
    };
    if (byKey && account !== undefined) {
      account.beginKeyPairing(request, method === 'device').then((setup) => {
        setBusy(false);
        setKeySetup(setup);
      }, failed);
      return;
    }
    backend.startPairing(request).then((result) => {
      onCode(result.code);
    }, failed);
  };
  const cancel = () => {
    setKeySetup(null);
    onFailure(null);
    void account?.cancelSetup();
  };

  return (
    <>
      {keySetup !== null && account !== undefined && (
        <KeySetupStep
          account={account}
          setup={keySetup}
          mode="pair"
          deviceOnly={method === 'device'}
          onSetup={setKeySetup}
          onFinish={() =>
            account.startKeyPairing().then((result) => {
              onCode(result.code);
            })
          }
          onCancel={cancel}
        />
      )}
      <p hidden={keySetup !== null} className="m-0 text-sm text-muted">
        {t('setup.hint')}
      </p>
      <form hidden={keySetup !== null} className="flex w-full flex-col gap-2 text-left" onSubmit={submit}>
        <JoinFields prefix="setup" />
        {byKey && <RpIdField prefix="setup" hint={t('setup.rpId.pair')} />}
        <MethodChoice way={way} mode="pair" />
        <Button type="submit" variant="primary" className="mt-2 py-2.5" disabled={busy || !way.ready}>
          {busy ? t('setup.starting') : t(byKey ? 'setup.key.submit' : 'setup.pair')}
        </Button>
      </form>
      {keySetup === null && <Failure code={failure} />}
    </>
  );
}

/**
 * Recovers the account with a recovery code (spec/05 §4, the CLI's `symbolon recover`): server, account, device name
 * and RP ID, and the way that protects the device (07 KS-14g); then the account fingerprint to compare with the sheet.
 * With a security key (05 §1.1 last paragraph) the keys are anchored next (KeySetupStep), then the code; otherwise
 * the code follows at once. The device joins unconfirmed (read-only until a confirmed device confirms it; its keys
 * become keys to the account only then); the backend is unlocked afterwards (onDone). Without a key store (keyStore
 * false) only the ways with a security key are offered.
 */
export function RecoverFlow({
  account,
  securityKey,
  keyStore,
  tpm,
  onDone,
}: Protection & {
  account: AccountBackend;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);
  const [fingerprint, setFingerprint] = useState<string | null>(null);
  const [matches, setMatches] = useState(false);
  const [code, setCode] = useState('');
  const [keySetup, setKeySetup] = useState<KeySetup | null>(null);
  // The keys are anchored; the code comes next.
  const [keysDone, setKeysDone] = useState(false);
  const way = useMethod({ securityKey, keyStore, tpm });
  const { byKey, method, tpmPin } = way;

  const restart = () => {
    setFingerprint(null);
    setMatches(false);
    setKeySetup(null);
    setKeysDone(false);
  };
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
  const confirmed = () => {
    if (!byKey) {
      setMatches(true);
      return;
    }
    setBusy(true);
    setFailure(null);
    account.recoverWithKeys(method === 'device').then(
      (setup) => {
        setBusy(false);
        setKeySetup(setup);
        setMatches(true);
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
    account.finishRecovery(typed, tpmPin).then(onDone, (error: unknown) => {
      const failed = errorCode(error);
      setBusy(false);
      setFailure(failed);
      if (failed !== 'invalid') {
        restart(); // the recovery was dropped; start again
      }
    });
  };
  const cancel = () => {
    restart();
    setFailure(null);
    void account.cancelSetup();
  };

  const keyStep = fingerprint !== null && keySetup !== null && !keysDone;
  return (
    <>
      {keyStep && (
        <KeySetupStep
          account={account}
          setup={keySetup}
          mode="recover"
          deviceOnly={method === 'device'}
          onSetup={setKeySetup}
          onFinish={() => {
            setKeysDone(true);
            return Promise.resolve();
          }}
          onCancel={cancel}
        />
      )}
      {fingerprint !== null && !keyStep && (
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
              <Button variant="danger" disabled={busy} onClick={cancel}>
                {t('setup.recover.differs')}
              </Button>
              <Button variant="primary" disabled={busy} onClick={confirmed}>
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
        <MethodChoice way={way} mode="recover" />
        <Button type="submit" variant="primary" className="mt-2 py-2.5" disabled={busy || !way.ready}>
          {busy ? t('setup.starting') : t('setup.recover.start')}
        </Button>
      </form>
      {fingerprint === null && <Failure code={failure} />}
    </>
  );
}

/**
 * Failures of a sign-in with a key after which the anchored keys stay for another try (spec/05 SK-7): a key that is no
 * passkey of the account, the PIN and the ceremony, an unreachable server. Any other failure (the server lied, LC-2; a
 * failed join; nothing running any more) dropped them: the sign-in begins anew.
 */
const SIGN_IN_RETRY: ReadonlySet<BackendErrorCode> = new Set<BackendErrorCode>([
  'security-key-unknown',
  'no-account-key',
  'pin-required',
  'pin-invalid',
  'security-key',
  'security-key-busy',
  'security-key-broker',
  'cancelled',
  'unavailable',
]);

/**
 * Signs in on a new device with a security key that is a passkey of the account (spec/05 SK-7, OI-282, the CLI's
 * `symbolon unlock --key`): server, account, device name and RP ID, and whether the keys protect this device only. The
 * keys that will unlock this device are anchored first (05 §1.1 steps 2–4, KeySetupStep); then one touch of a key that
 * is a passkey of the account (the PIN once) signs in. The device joins unconfirmed (read-only until a confirmed device
 * confirms it; its keys become keys to the account only then); the backend is unlocked afterwards (onDone). Only offered
 * where the app reaches security keys (SetupScreen).
 */
export function SignInFlow({
  account,
  securityKey,
  onDone,
  onPair,
}: {
  account: AccountBackend;
  securityKey: SecurityKeyBackend | undefined;
  onDone: () => void;
  /** Goes to the pairing, for an account without a key to sign in with. */
  onPair: () => void;
}) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);
  const [dropped, setDropped] = useState(false);
  const [keySetup, setKeySetup] = useState<KeySetup | null>(null);
  const way = useMethod({ securityKey, keyStore: false, tpm: null });
  const deviceOnly = way.method === 'device';

  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    setFailure(null);
    setDropped(false);
    const request: RecoveryRequest = {
      server: field(form, 'server'),
      handle: field(form, 'handle'),
      deviceName: field(form, 'device'),
      rpId: field(form, 'rpid'),
    };
    account.beginKeySignIn(request, deviceOnly).then(
      (setup) => {
        setBusy(false);
        setKeySetup(setup);
      },
      (error: unknown) => {
        setBusy(false);
        setFailure(errorCode(error));
      },
    );
  };
  const signIn = (pin: string) =>
    account.finishKeySignIn(pin).then(onDone, (error: unknown) => {
      const code = errorCode(error);
      if (SIGN_IN_RETRY.has(code)) {
        throw new BackendError(code); // the key step shows it; the keys stay
      }
      setKeySetup(null);
      setFailure(code);
      setDropped(true);
      void account.cancelSetup(); // whatever is left of it
    });
  const cancel = () => {
    setKeySetup(null);
    setFailure(null);
    void account.cancelSetup();
  };

  const noKey = failure === 'no-account-key';

  return (
    <>
      {keySetup !== null && (
        <KeySetupStep
          account={account}
          setup={keySetup}
          mode="signin"
          deviceOnly={deviceOnly}
          onSetup={setKeySetup}
          onFinish={signIn}
          onCancel={cancel}
        />
      )}
      <p hidden={keySetup !== null || noKey} className="m-0 text-sm text-muted">
        {t('setup.signin.hint')}
      </p>
      <form hidden={keySetup !== null || noKey} className="flex w-full flex-col gap-2 text-left" onSubmit={submit}>
        <JoinFields prefix="signin" />
        <RpIdField prefix="signin" hint={t('setup.rpId.signin')} />
        <MethodChoice way={way} mode="signin" />
        <Button type="submit" variant="primary" className="mt-2 py-2.5" disabled={busy || !way.ready}>
          {busy ? t('setup.starting') : t('setup.key.submit')}
        </Button>
      </form>
      <Failure code={failure} />
      {noKey && (
        <>
          <Button variant="primary" className="w-full py-2.5" onClick={onPair}>
            {t('setup.signin.pair')}
          </Button>
          <Button className="w-full py-2.5" onClick={cancel}>
            {t('setup.signin.other')}
          </Button>
        </>
      )}
      {dropped && (
        <p role="alert" className="m-0 text-sm text-bad">
          {t('setup.signin.dropped')}
        </p>
      )}
    </>
  );
}
