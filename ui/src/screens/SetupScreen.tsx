import { useCallback, useEffect, useState, type ReactNode, type SubmitEvent } from 'react';
import { useBackend } from '../backend/context';
import { errorCode, type BackendErrorCode, type SetupState } from '../backend/types';
import { LoadingState } from '../components/common';
import { Icon } from '../components/icons';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { CreateAccountFlow, RecoverFlow } from './AccountSetup';

type Mode = 'pair' | 'create' | 'recover';
const MODES: readonly Mode[] = ['pair', 'create', 'recover'];

/**
 * Setup of an installation without a device: pair it with a device of the account (spec 05 §3), create a new account
 * (05 §1) or recover one with a recovery code (05 §4; AccountSetup.tsx, where the backend offers it). For pairing the
 * backend creates the device key in the key store, starts the rendezvous and returns the 130-bit code; the user types
 * it on the other device (`symbolon pair --accept`). Without a key store only a new account with security keys is
 * possible (spec/07 KS-14g, 05 §1.1); without keys either, the setup stops.
 */
export function SetupScreen({ initial, onPaired }: { initial: SetupState; onPaired: () => void }) {
  const { t } = useI18n();
  const backend = useBackend();
  const [code, setCode] = useState<string | null>(initial.code);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);
  const [mode, setMode] = useState<Mode>('pair');
  const account = backend.account;
  const securityKey = backend.securityKey;
  const noKeyStore = initial.keyStore === null;
  // KS-14g: without a key store the keys are the only way; whether the app reaches any decides what is offered.
  const loadKeys = useCallback(
    () =>
      noKeyStore && account !== undefined && securityKey !== undefined
        ? securityKey.getSecurityKey().then((status) => status.available)
        : Promise.resolve(false),
    [noKeyStore, account, securityKey],
  );
  const keys = useAsync(loadKeys).state;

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
      setBusy(false);
    });
    return () => {
      active = false;
    };
  }, [backend, code, onPaired]);

  if (noKeyStore) {
    if (keys.status === 'loading') {
      return (
        <Frame title={t('setup.title')}>
          <LoadingState />
        </Frame>
      );
    }
    if (keys.status === 'ok' && keys.data && account !== undefined) {
      return (
        <Frame title={t('setup.create.title')}>
          <p className="m-0 text-sm text-muted">{t('setup.keysOnly')}</p>
          <CreateAccountFlow account={account} securityKey={securityKey} keyStore={false} onDone={onPaired} />
        </Frame>
      );
    }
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

  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget.elements;
    const value = (name: string) => (form.namedItem(name) as HTMLInputElement).value;
    setBusy(true);
    setFailure(null);
    backend
      .startPairing({
        server: value('server'),
        handle: value('handle'),
        deviceName: value('device'),
      })
      .then(
        (result) => {
          setCode(result.code);
        },
        (error: unknown) => {
          setBusy(false);
          setFailure(errorCode(error));
        },
      );
  };

  const modes =
    account === undefined ? null : (
      <div role="group" aria-label={t('setup.modes')} className="flex w-full gap-1 rounded-lg bg-page p-1">
        {MODES.map((m) => (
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
        <CreateAccountFlow account={account} securityKey={backend.securityKey} onDone={onPaired} />
      </Frame>
    );
  }
  if (account !== undefined && mode === 'recover') {
    return (
      <Frame title={t('setup.recover.title')}>
        {modes}
        <RecoverFlow account={account} onDone={onPaired} />
      </Frame>
    );
  }
  return (
    <Frame title={t('setup.title')}>
      {modes}
      <p className="m-0 text-sm text-muted">{t('setup.hint')}</p>
      <form className="flex w-full flex-col gap-2 text-left" onSubmit={submit}>
        <Label htmlFor="setup-server">{t('setup.server')}</Label>
        <Input id="setup-server" name="server" type="url" required placeholder="https://vault.example.org" autoComplete="off" spellCheck={false} />
        <Label htmlFor="setup-handle">{t('setup.handle')}</Label>
        <Input id="setup-handle" name="handle" required autoComplete="off" spellCheck={false} />
        <Label htmlFor="setup-device">{t('setup.device')}</Label>
        <Input id="setup-device" name="device" required maxLength={64} defaultValue={t('setup.device.default')} />
        <Button type="submit" variant="primary" className="mt-2 py-2.5" disabled={busy}>
          {busy ? t('setup.starting') : t('setup.pair')}
        </Button>
      </form>
      {failure !== null && (
        <p role="alert" className="m-0 text-sm text-bad">
          {t(`error.${failure}`)}
        </p>
      )}
      {account === undefined && <p className="m-0 text-xs text-muted">{t('setup.noAccount')}</p>}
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
      </section>
    </main>
  );
}
