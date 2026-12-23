import { useCallback, useState } from 'react';
import type { AccountBackend, DeletionResult } from '../backend/account-types';
import { useBackend } from '../backend/context';
import { ErrorState, LoadingState } from '../components/common';
import { useFailure } from '../components/toast';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useRestart } from '../lib/restart';
import { useAsync } from '../lib/useAsync';

/** The account deletion of the settings, shown where the backend has account maintenance. */
export function AccountDeletionSection() {
  const account = useBackend().account;
  if (account === undefined) {
    return null;
  }
  return <AccountDeletionCard account={account} />;
}

/**
 * Deleting the account (spec/05 §15.1, OI-75), as `symbolon account delete`: the dialog says what is lost, the user
 * types the account's handle, and only then the button deletes. Vaults and orgs to hand over first are listed (AD-4);
 * after the deletion the app shows the setup again (AD-8).
 */
export function AccountDeletionCard({ account }: { account: AccountBackend }) {
  const { t } = useI18n();
  const load = useCallback(() => account.getAccount(), [account]);
  const { state, reload } = useAsync(load);
  const [open, setOpen] = useState(false);
  return (
    <section aria-labelledby="deletion-heading" className="flex max-w-md flex-col gap-2 rounded-xl border border-bad px-4 py-3">
      <h3 id="deletion-heading" className="m-0 text-sm font-semibold text-bad">
        {t('deletion.title')}
      </h3>
      <p className="m-0 text-xs text-muted">{t('deletion.hint')}</p>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <>
          <div>
            <Button
              size="sm"
              variant="danger"
              onClick={() => {
                setOpen(true);
              }}
            >
              {t('deletion.open')}
            </Button>
          </div>
          <Dialog open={open} onOpenChange={setOpen}>
            {open && (
              <DialogContent
                title={t('deletion.dialog.title', { handle: state.data.handle })}
                description={t('deletion.dialog.body', { server: state.data.server })}
              >
                <DeletionForm account={account} handle={state.data.handle} />
              </DialogContent>
            )}
          </Dialog>
        </>
      )}
    </section>
  );
}

function DeletionForm({ account, handle }: { account: AccountBackend; handle: string }) {
  const { t, dateTime } = useI18n();
  const fail = useFailure();
  const restart = useRestart();
  const [typed, setTyped] = useState('');
  const [result, setResult] = useState<DeletionResult | null>(null);
  const remove = () => {
    // The backend locks after the deletion; the lock event may unmount this form before the result arrives.
    account.deleteAccount(typed).then((r) => {
      if (r.deleted) {
        restart?.(r.localRemoved ? undefined : t('deletion.localLeft'));
        return;
      }
      setResult(r);
    }, fail);
  };
  return (
    <div className="flex flex-col gap-3 px-[18px] py-3">
      {result?.allowedFrom != null && (
        <p role="alert" className="m-0 text-[13px] text-bad">
          {t('deletion.tooEarly', { date: dateTime(result.allowedFrom) })}
        </p>
      )}
      {result !== null && result.allowedFrom === null && (
        <div role="alert" className="flex flex-col gap-1 text-[13px] text-bad">
          <p className="m-0">{t('deletion.blocked')}</p>
          <ul className="m-0 pl-5">
            {result.blockers.map((b) => (
              <li key={`${b.kind}-${b.name}`}>{t(`deletion.blocker.${b.kind}`, { name: b.name, members: b.members })}</li>
            ))}
          </ul>
        </div>
      )}
      <Label className="flex flex-col gap-1">
        {t('deletion.dialog.handle', { handle })}
        <Input
          value={typed}
          autoComplete="off"
          spellCheck={false}
          onChange={(event) => {
            setTyped(event.target.value);
          }}
        />
      </Label>
      <div className="flex justify-end gap-2">
        <DialogClose asChild>
          <Button>{t('confirm.cancel')}</Button>
        </DialogClose>
        <Button variant="danger" disabled={typed !== handle} onClick={remove}>
          {t('deletion.dialog.confirm')}
        </Button>
      </div>
    </div>
  );
}
