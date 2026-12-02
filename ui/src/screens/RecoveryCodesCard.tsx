import { useCallback, useState } from 'react';
import type { AccountBackend, RecoveryCodesResult, RecoverySheet } from '../backend/account-types';
import { useBackend } from '../backend/context';
import { ErrorState, LoadingState } from '../components/common';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { RecoverySheetView, TypeBackForm } from './RecoverySheet';

/** The recovery-code card of the settings, shown where the backend has account maintenance. */
export function RecoveryCodesSection() {
  const account = useBackend().account;
  if (account === undefined) {
    return null;
  }
  return <RecoveryCodesCard account={account} />;
}

/**
 * New recovery codes (spec/05 §7, OI-75): the user confirms, the backend returns the sheet of an unsigned set once,
 * the user writes it down or prints it and types one code back; only then is the set stored. Closing the dialog
 * discards the set. The codes live only in this component's state while the dialog is open.
 */
export function RecoveryCodesCard({ account }: { account: AccountBackend }) {
  const { t } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const fail = useFailure();
  const load = useCallback(() => backend.getSecurityReport().then((r) => r.recoveryCodes), [backend]);
  const { state, reload } = useAsync(load);
  const [ask, setAsk] = useState<ConfirmRequest | null>(null);
  const [sheet, setSheet] = useState<RecoverySheet | null>(null);
  const [typing, setTyping] = useState(false);

  const close = () => {
    setSheet(null);
    setTyping(false);
  };
  const cancel = () => {
    close();
    account.discardRecoveryCodes().catch(fail);
  };
  const create = () => {
    setAsk(null);
    account.newRecoveryCodes().then(setSheet, fail);
  };
  const done = (result: RecoveryCodesResult) => {
    close();
    reload();
    if (!result.stored) {
      notify(t('recovery.dropped'));
      return;
    }
    notify(result.removed > 0 ? t('recovery.storedReplaced', { removed: result.removed }) : t('recovery.stored'));
  };
  const failed = (error: unknown) => {
    close();
    reload();
    fail(error);
  };

  return (
    <section aria-labelledby="recovery-heading" className="flex max-w-md flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3">
      <h3 id="recovery-heading" className="m-0 text-sm font-semibold">
        {t('recovery.title')}
      </h3>
      <p className="m-0 text-xs text-muted">{t('recovery.hint')}</p>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <div className="flex items-center gap-2 text-sm">
          <span className="min-w-0 flex-1">{t('recovery.count', state.data)}</span>
          <Button
            size="sm"
            onClick={() => {
              const counts = { remaining: state.data.remaining, total: state.data.total };
              setAsk({
                title: t('recovery.ask.title'),
                body: counts.remaining > 0 ? t('recovery.ask.replace', counts) : t('recovery.ask.body', counts),
                confirm: t('recovery.ask.confirm'),
                onConfirm: create,
              });
            }}
          >
            {t('recovery.new')}
          </Button>
        </div>
      )}
      <ConfirmDialog
        request={ask}
        onCancel={() => {
          setAsk(null);
        }}
      />
      <Dialog
        open={sheet !== null}
        onOpenChange={(open) => {
          if (!open) {
            cancel();
          }
        }}
      >
        {sheet !== null && (
          <DialogContent title={t('recovery.sheet.title')} description={t('recovery.sheet.description')}>
            <div className="flex flex-col gap-3 overflow-y-auto px-[18px] py-3">
              {typing ? (
                <TypeBackForm check={(code) => account.confirmRecoveryCodes(code)} onResult={done} onFailure={failed} />
              ) : (
                <RecoverySheetView sheet={sheet} />
              )}
              <div className="flex justify-end gap-2">
                <DialogClose asChild>
                  <Button>{t('confirm.cancel')}</Button>
                </DialogClose>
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
          </DialogContent>
        )}
      </Dialog>
    </section>
  );
}
