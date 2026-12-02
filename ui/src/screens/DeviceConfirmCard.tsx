import { useCallback, useEffect, useState, type SubmitEvent } from 'react';
import type { AccountBackend } from '../backend/account-types';
import { useBackend } from '../backend/context';
import { errorCode } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

/** The head-confirmation card of the settings, shown where the backend has account maintenance. */
export function DeviceConfirmSection() {
  const account = useBackend().account;
  if (account === undefined) {
    return null;
  }
  return <DeviceConfirmCard account={account} />;
}

/**
 * Head confirmation (spec/05 §3.1, OI-75). An unconfirmed device (after a recovery) shows a code and waits for a
 * confirmed device; a confirmed device takes the code of another one, shows which device asks and who added it, and
 * confirms exactly that device after the user agreed.
 */
export function DeviceConfirmCard({ account }: { account: AccountBackend }) {
  const { t } = useI18n();
  const backend = useBackend();
  const load = useCallback(() => backend.getSyncStatus(), [backend]);
  const { state, reload } = useAsync(load);
  return (
    <section aria-labelledby="confirm-heading" className="flex max-w-md flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3">
      <h3 id="confirm-heading" className="m-0 text-sm font-semibold">
        {t('confirm.title')}
      </h3>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' &&
        (state.data.device === 'unconfirmed' ? (
          <ConfirmThisDevice account={account} onConfirmed={reload} />
        ) : (
          <ConfirmOtherDevice account={account} />
        ))}
    </section>
  );
}

function ConfirmThisDevice({ account, onConfirmed }: { account: AccountBackend; onConfirmed: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [code, setCode] = useState<string | null>(null);

  // While a code is shown, wait for the other device; a cancel returns to the start, other failures are reported.
  useEffect(() => {
    if (code === null) {
      return;
    }
    let active = true;
    account.awaitConfirmation().then(
      () => {
        notify(t('confirm.done'));
        onConfirmed();
      },
      (error: unknown) => {
        if (!active) {
          return;
        }
        setCode(null);
        if (errorCode(error) !== 'cancelled') {
          fail(error);
        }
      },
    );
    return () => {
      active = false;
    };
  }, [account, code, fail, notify, onConfirmed, t]);

  if (code === null) {
    return (
      <>
        <p className="m-0 text-xs text-warn">{t('confirm.unconfirmed')}</p>
        <Button
          size="sm"
          className="self-start"
          onClick={() => {
            account.startConfirmation().then((r) => {
              setCode(r.code);
            }, fail);
          }}
        >
          {t('confirm.start')}
        </Button>
      </>
    );
  }
  return (
    <>
      <p className="m-0 text-xs text-muted">{t('confirm.code.hint')}</p>
      <p className="m-0 rounded-lg border border-line bg-page px-3 py-2 font-mono text-lg tracking-wider select-all">{code}</p>
      <p role="status" className="m-0 text-sm">
        {t('confirm.waiting')}
      </p>
      <Button
        size="sm"
        className="self-start"
        onClick={() => {
          void account.cancelConfirmation();
        }}
      >
        {t('setup.cancel')}
      </Button>
    </>
  );
}

function ConfirmOtherDevice({ account }: { account: AccountBackend }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [code, setCode] = useState('');
  const [ask, setAsk] = useState<ConfirmRequest | null>(null);

  const check = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const typed = code;
    account.getConfirmationRequest(typed).then((r) => {
      setAsk({
        title: t('confirm.ask.title', { name: r.deviceName }),
        body: t('confirm.ask.body', {
          by: r.addedByName,
          kind: t(`confirm.kind.${r.addedByKind}`),
        }),
        confirm: t('confirm.ask.confirm'),
        onConfirm: () => {
          setAsk(null);
          account.approveConfirmation(typed, r.deviceId).then(() => {
            setCode('');
            notify(t('confirm.approved', { name: r.deviceName }));
          }, fail);
        },
      });
    }, fail);
  };
  return (
    <form className="flex flex-col gap-2" onSubmit={check}>
      <p className="m-0 text-xs text-muted">{t('confirm.other')}</p>
      <Label className="flex flex-col gap-1">
        {t('confirm.other.code')}
        <Input
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          value={code}
          onChange={(event) => {
            setCode(event.target.value);
          }}
        />
      </Label>
      <Button type="submit" size="sm" className="self-start" disabled={code.trim() === ''}>
        {t('confirm.other.check')}
      </Button>
      <ConfirmDialog
        request={ask}
        onCancel={() => {
          setAsk(null);
        }}
      />
    </form>
  );
}
