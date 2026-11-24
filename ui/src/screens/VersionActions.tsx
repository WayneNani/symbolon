import { useCallback, useState } from 'react';
import { useBackend } from '../backend/context';
import { ErrorState, LoadingState } from '../components/common';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

/**
 * What the history offers for an older version (spec 04 HI-8, HI-9; OI-61): its attachments to save and, in a
 * writable vault, restoring it as a new version after a confirmation.
 */
export function VersionActions({
  itemId,
  rev,
  writable,
  onRestored,
}: {
  itemId: string;
  rev: number;
  writable: boolean;
  onRestored: () => void;
}) {
  const { t, size } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const fail = useFailure();
  const [confirm, setConfirm] = useState<ConfirmRequest | null>(null);
  const load = useCallback(() => backend.getVersionAttachments(itemId, rev), [backend, itemId, rev]);
  const { state, reload } = useAsync(load);
  return (
    <section aria-labelledby="version-actions" className="flex flex-col gap-2">
      <h3 id="version-actions" className="m-0 text-sm font-semibold">
        {t('history.version.files', { rev })}
      </h3>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && state.data.length === 0 && <p className="m-0 text-sm text-muted">{t('history.version.noFiles')}</p>}
      {state.status === 'ok' && state.data.length > 0 && (
        <ul className="m-0 flex list-none flex-col gap-1 p-0">
          {state.data.map((a) => (
            <li key={a.id} className="flex items-center gap-2 text-sm">
              <span className="min-w-0 flex-1 break-all">{a.name}</span>
              <span className="text-xs text-muted">{size(a.size)}</span>
              <Button
                size="sm"
                aria-label={t('history.version.saveLabel', { name: a.name })}
                onClick={() => {
                  backend.saveVersionAttachment(itemId, rev, a.id).then((saved) => {
                    if (saved) {
                      notify(t('history.version.saved', { name: a.name }));
                    }
                  }, fail);
                }}
              >
                {t('history.version.save')}
              </Button>
            </li>
          ))}
        </ul>
      )}
      {writable && (
        <div>
          <Button
            onClick={() => {
              setConfirm({
                title: t('history.restore.title', { rev }),
                body: t('history.restore.body'),
                confirm: t('history.restore'),
                onConfirm: () => {
                  setConfirm(null);
                  backend.restoreVersion(itemId, rev).then(() => {
                    notify(t('history.restored', { rev }));
                    onRestored();
                  }, fail);
                },
              });
            }}
          >
            {t('history.restore')}
          </Button>
        </div>
      )}
      <ConfirmDialog
        request={confirm}
        onCancel={() => {
          setConfirm(null);
        }}
      />
    </section>
  );
}
