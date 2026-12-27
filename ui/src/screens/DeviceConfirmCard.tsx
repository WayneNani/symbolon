import { useCallback, useEffect, useState, type SubmitEvent } from 'react';
import type { AccountBackend, PastAuthority } from '../backend/account-types';
import { useBackend } from '../backend/context';
import { errorCode } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { useConfirm } from '../components/confirm';
import { FormDialog } from '../components/formdialog';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';
import { cn } from '../lib/cn';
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
  const [alone, setAlone] = useState(false);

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
        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            onClick={() => {
              account.startConfirmation().then((r) => {
                setCode(r.code);
              }, fail);
            }}
          >
            {t('confirm.start')}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setAlone(true);
            }}
          >
            {t('confirm.history.open')}
          </Button>
        </div>
        {alone && (
          <HistoryDialog
            account={account}
            onClose={() => {
              setAlone(false);
            }}
            onDone={() => {
              notify(t('confirm.done'));
              onConfirmed();
            }}
          />
        )}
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

/** The confirmation without another device: the user recognises everything that ever had access (spec/05 CF-5). */
function HistoryDialog({ account, onClose, onDone }: { account: AccountBackend; onClose: () => void; onDone: () => void }) {
  const { t } = useI18n();
  const load = useCallback(() => account.getAccountHistory(), [account]);
  const { state, reload } = useAsync(load);
  const [known, setKnown] = useState(false);
  const history = state.status === 'ok' ? state.data : null;
  const checked = history?.own === 'exact' || history?.own === 'unwitnessed';
  return (
    <FormDialog
      title={t('confirm.history.title')}
      description={t('confirm.history.hint')}
      submit={t('confirm.history.submit')}
      ready={checked && known}
      send={async () => {
        if (history !== null) {
          await account.confirmByHistory(history.head, history.own).then(onDone);
        }
      }}
      explain={(code) => {
        if (code !== 'changed') {
          return null;
        }
        setKnown(false);
        reload();
        return t('confirm.history.changed');
      }}
      onClose={onClose}
    >
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {history !== null && (
        <>
          <ul className="m-0 flex max-h-[45vh] list-none flex-col overflow-y-auto rounded-lg border border-line p-0">
            {history.authorities.map((a, i) => (
              <PastAuthorityRow key={i} authority={a} />
            ))}
          </ul>
          {history.own !== 'exact' && (
            <p className={cn('m-0', checked ? 'text-warn' : 'text-bad')}>{t(`confirm.history.${history.own}`)}</p>
          )}
          {checked && (
            <>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={known}
                  onChange={() => {
                    setKnown(!known);
                  }}
                />
                {t('confirm.history.check')}
              </label>
              <p className="m-0 text-xs text-muted">{t('confirm.history.doubt')}</p>
            </>
          )}
        </>
      )}
    </FormDialog>
  );
}

function PastAuthorityRow({ authority: a }: { authority: PastAuthority }) {
  const { t, date } = useI18n();
  const texts = { kind: t(`confirm.kind.${a.kind}`), date: a.addedAt === null ? '–' : date(a.addedAt), by: a.addedBy };
  return (
    <li className="flex items-center gap-2 border-b border-line px-3 py-2 last:border-b-0">
      <div className="min-w-0 flex-1">
        <div className="break-words">{a.count > 1 ? t('confirm.history.set', { name: a.name, count: a.count }) : a.name}</div>
        <div className="text-xs text-muted">{t(a.addedBy === '' ? 'confirm.history.added' : 'confirm.history.by', texts)}</div>
      </div>
      {a.current && <Badge>{t('confirm.history.current')}</Badge>}
      {a.removedAt !== null && <Badge tone="warn">{t('confirm.history.removed', { date: date(a.removedAt) })}</Badge>}
    </li>
  );
}

function ConfirmOtherDevice({ account }: { account: AccountBackend }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [code, setCode] = useState('');
  const { ask, dialog } = useConfirm();

  const check = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const typed = code;
    account.getConfirmationRequest(typed).then((r) => {
      ask({
        title: t('confirm.ask.title', { name: r.deviceName }),
        body: t('confirm.ask.body', {
          by: r.addedByName,
          kind: t(`confirm.kind.${r.addedByKind}`),
        }),
        confirm: t('confirm.ask.confirm'),
        onConfirm: () => {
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
      {dialog}
    </form>
  );
}
