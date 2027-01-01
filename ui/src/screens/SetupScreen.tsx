import { AccountSwitch } from './AccountSwitch';
import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { useBackend } from '../backend/context';
import { errorCode, type BackendErrorCode, type SetupState } from '../backend/types';
import { LoadingState } from '../components/common';
import { Icon } from '../components/icons';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { CreateAccountFlow, PairFlow, RecoverFlow, SignInFlow } from './AccountSetup';
import { useTpm } from './TpmPin';

type Mode = 'pair' | 'create' | 'recover' | 'signin';
const MODES: readonly Mode[] = ['pair', 'create', 'recover'];
/** Where the app reaches security keys, a sign-in with a key that is a passkey of the account comes fourth (05 SK-7). */
const KEY_MODES: readonly Mode[] = [...MODES, 'signin'];

/**
 * Setup of an installation without a device: pair it with a device of the account (spec 05 §3), create a new account
 * (05 §1) or recover one with a recovery code (05 §4; AccountSetup.tsx, where the backend offers it). Each way protects
 * the device with the key store or with security keys (07 KS-14g, 05 §1.1). Where the app reaches security keys, a
 * fourth way signs in with a key that is a passkey of the account (05 SK-7). For pairing the backend creates the device
 * key, starts the rendezvous and returns the 130-bit code; the user types it on the other device
 * (`symbolon pair --accept`). Without a key store the ways with security keys and the TPM remain; without those either,
 * the setup stops.
 */
export function SetupScreen({ initial, onPaired }: { initial: SetupState; onPaired: () => void }) {
  const { t } = useI18n();
  const backend = useBackend();
  const [code, setCode] = useState<string | null>(initial.code);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);
  const [mode, setMode] = useState<Mode>('pair');
  const account = backend.account;
  const securityKey = backend.securityKey;
  const noKeyStore = initial.keyStore === null;
  // Whether the app reaches security keys (keys need the account maintenance): KS-14g, without a key store the keys are
  // the only way and decide what is offered; the sign-in with a key is offered only with them.
  const loadKeys = useCallback(
    () =>
      account !== undefined && securityKey !== undefined
        ? securityKey.getSecurityKey().then((status) => status.available)
        : Promise.resolve(false),
    [account, securityKey],
  );
  const keys = useAsync(loadKeys).state;
  const keysReached = keys.status === 'ok' && keys.data;
  const { tpm, loading } = useTpm();

  // While a code is shown, wait for the other device. A cancel (by the user or the backend's timeout) returns to the
  // form; any other failure is shown there.
  useEffect(() => {
    if (code === null) {
      return;
    }
    let active = true;
    backend.awaitPairing().then(onPaired, (error: unknown) => {
      if (!active) {
        return;
      }
      const failed = errorCode(error);
      setFailure(failed === 'cancelled' ? null : failed);
      setCode(null);
    });
    return () => {
      active = false;
    };
  }, [backend, code, onPaired]);

  if (noKeyStore && (keys.status === 'loading' || loading)) {
    return (
      <Frame title={t('setup.title')}>
        <LoadingState />
      </Frame>
    );
  }
  if (noKeyStore && !keysReached && tpm === null) {
    return (
      <Frame title={t('setup.title')}>
        <p role="alert" className="m-0 text-sm text-bad">
          {t('setup.noKeyStore')}
        </p>
      </Frame>
    );
  }

  if (code !== null) {
    return (
      <Frame title={t('setup.code.title')}>
        <p className="m-0 text-sm text-muted">{t('setup.code.hint')}</p>
        <p className="m-0 rounded-lg border border-line bg-page px-3 py-2 font-mono text-lg tracking-wider select-all">
          {code}
        </p>
        <PairingQR code={code} />
        <p className="m-0 text-xs text-muted">{t('setup.code.warning')}</p>
        <p role="status" className="m-0 text-sm">
          {t('setup.code.waiting')}
        </p>
        <Button
          onClick={() => {
            void backend.cancelPairing();
          }}
        >
          {t('setup.cancel')}
        </Button>
      </Frame>
    );
  }

  const protection = { securityKey, keyStore: !noKeyStore, tpm };
  const keysOnly = noKeyStore && <p className="m-0 text-sm text-muted">{t(tpm === null ? 'setup.keysOnly' : 'setup.noSystemStore')}</p>;
  const modes =
    account === undefined ? null : (
      <div role="group" aria-label={t('setup.modes')} className="flex w-full gap-1 rounded-lg bg-page p-1">
        {(keysReached ? KEY_MODES : MODES).map((m) => (
          <Button
            key={m}
            size="sm"
            variant={mode === m ? 'primary' : 'ghost'}
            aria-pressed={mode === m}
            className="flex-1 py-1.5"
            onClick={() => {
              setMode(m);
            }}
          >
            {t(`setup.mode.${m}`)}
          </Button>
        ))}
      </div>
    );
  if (account !== undefined && mode === 'create') {
    return (
      <Frame title={t('setup.create.title')}>
        {modes}
        {keysOnly}
        <CreateAccountFlow account={account} {...protection} onDone={onPaired} />
      </Frame>
    );
  }
  if (account !== undefined && mode === 'recover') {
    return (
      <Frame title={t('setup.recover.title')}>
        {modes}
        {keysOnly}
        <RecoverFlow account={account} {...protection} onDone={onPaired} />
      </Frame>
    );
  }
  if (account !== undefined && mode === 'signin') {
    return (
      <Frame title={t('setup.signin.title')}>
        {modes}
        {keysOnly}
        <SignInFlow
          account={account}
          securityKey={securityKey}
          onDone={onPaired}
          onPair={() => {
            setMode('pair');
          }}
        />
      </Frame>
    );
  }
  return (
    <Frame title={t('setup.title')}>
      {modes}
      {keysOnly}
      <PairFlow
        backend={backend}
        account={account}
        {...protection}
        failure={failure}
        onFailure={setFailure}
        onCode={setCode}
      />
      {initial.keyStore === 'file' && <p className="m-0 text-xs text-warn">{t('setup.fileKey')}</p>}
    </Frame>
  );
}

function Frame({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="grid flex-1 place-items-center bg-bg p-4">
      <section
        aria-labelledby="setup-title"
        className="flex w-full max-w-md flex-col items-center gap-3 rounded-2xl border border-line bg-panel px-6 py-8 text-center shadow-xl"
      >
        <span className="grid size-14 place-items-center rounded-2xl bg-accent-soft text-accent">
          <Icon name="lock" className="size-7" />
        </span>
        <h1 id="setup-title" className="m-0 text-xl font-semibold">
          {title}
        </h1>
        {children}
        <AccountSwitch />
      </section>
    </main>
  );
}

/** The pairing code for the camera of a phone (05 PR-9). Without a picture the typed code remains. */
function PairingQR({ code }: { code: string }) {
  const { t } = useI18n();
  const backend = useBackend();
  const load = useCallback(() => backend.pairingQR(code), [backend, code]);
  const { state } = useAsync(load);
  if (state.status !== 'ok') {
    return null;
  }
  const { size, path } = state.data;
  // Black on white in both color schemes: scanners expect it.
  return (
    <svg
      role="img"
      aria-label={t('setup.code.qr')}
      viewBox={`0 0 ${String(size)} ${String(size)}`}
      shapeRendering="crispEdges"
      className="size-56 self-center rounded-lg border border-line bg-white"
    >
      <path d={path} fill="black" />
    </svg>
  );
}
