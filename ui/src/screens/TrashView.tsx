import { useCallback, useState } from 'react';
import { useBackend } from '../backend/context';
import type { TrashedItem, VaultSummary } from '../backend/types';
import { Avatar, EmptyState, ErrorState, LoadingState } from '../components/common';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

export interface TrashViewProps {
  vaults: VaultSummary[];
  /** Called after an item was restored or purged (counts and the item list change). */
  onChanged: () => void;
}

/** Items in the trash (spec 04 §5): restore, or purge for good after a confirmation. Content is never shown here. */
export function TrashView({ vaults, onChanged }: TrashViewProps) {
  const { t } = useI18n();
  const backend = useBackend();
  const load = useCallback(() => backend.listTrash(), [backend]);
  const { state, reload } = useAsync(load);
  return (
    <section aria-labelledby="trash-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <div>
        <h2 id="trash-heading" className="m-0 text-xl font-semibold">
          {t('trash.title')}
        </h2>
        <p className="m-0 text-sm text-muted">{t('trash.description')}</p>
      </div>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <TrashList
          items={state.data}
          vaults={vaults}
          onChanged={() => {
            reload();
            onChanged();
          }}
        />
      )}
    </section>
  );
}

function TrashList({ items, vaults, onChanged }: { items: TrashedItem[]; vaults: VaultSummary[]; onChanged: () => void }) {
  const { t, date } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const fail = useFailure();
  const [confirm, setConfirm] = useState<ConfirmRequest | null>(null);

  if (items.length === 0) {
    return <EmptyState icon="trash" title={t('trash.empty.title')} body={t('trash.empty.body')} />;
  }

  const restore = (item: TrashedItem) => {
    backend.restoreItem(item.id).then(() => {
      notify(t('trash.restored', { title: item.title }));
      onChanged();
    }, fail);
  };

  const purge = (item: TrashedItem) => {
    setConfirm({
      title: t('trash.confirmTitle', { title: item.title }),
      body: t('trash.confirmBody'),
      confirm: t('trash.purge'),
      onConfirm: () => {
        setConfirm(null);
        backend.purgeItem(item.id).then(() => {
          notify(t('trash.purged', { title: item.title }));
          onChanged();
        }, fail);
      },
    });
  };

  return (
    <>
      <ul className="m-0 list-none rounded-xl border border-line bg-panel p-0">
        {items.map((item) => (
          <li key={item.id} className="flex flex-wrap items-center gap-3 border-b border-line px-3.5 py-2.5 last:border-b-0">
            <Avatar title={item.title} />
            <div className="min-w-0 flex-1">
              <b className="block truncate">{item.title}</b>{' '}
              <span className="block text-[12.5px] text-muted">
                {[
                  vaults.find((vault) => vault.id === item.vaultId)?.name,
                  t('trash.trashedAt', { date: date(item.trashedAt) }),
                  t('trash.purgeAt', { date: date(item.purgeAt) }),
                ]
                  .filter((part) => part !== undefined)
                  .join(' · ')}
              </span>
            </div>
            {!item.writable && <Badge>{t('trash.readOnly')}</Badge>}
            <Button
              size="sm"
              disabled={!item.writable}
              aria-label={t('trash.restoreLabel', { title: item.title })}
              onClick={() => {
                restore(item);
              }}
            >
              {t('trash.restore')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              disabled={!item.writable}
              aria-label={t('trash.purgeLabel', { title: item.title })}
              onClick={() => {
                purge(item);
              }}
            >
              {t('trash.purge')}
            </Button>
          </li>
        ))}
      </ul>
      <ConfirmDialog
        request={confirm}
        onCancel={() => {
          setConfirm(null);
        }}
      />
    </>
  );
}
