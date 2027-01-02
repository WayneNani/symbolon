import { useState } from 'react';
import { useBackend } from '../backend/context';
import type { Leaving } from '../backend/transfer-types';
import { errorCode, type ItemSummary, type VaultSummary } from '../backend/types';
import { useConfirm } from '../components/confirm';
import { Icon } from '../components/icons';
import { Note } from '../components/note';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { quoted } from '../lib/quoted';

interface SelectionPanelProps {
  items: ItemSummary[];
  vaults: VaultSummary[];
  onTransfer: () => void;
  /** Called after an action changed the items. */
  onDone: () => void;
  /** Called when only some went to the trash: the others stay selected. */
  onKept: () => void;
}

/** What to do with the selected items; it stands where the item would be shown. */
export function SelectionPanel({ items, vaults, onTransfer, onDone, onKept }: SelectionPanelProps) {
  const { t, tp, list } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const fail = useFailure();
  const { ask, dialog } = useConfirm();
  /** What did not go to the trash, with the reason. */
  const [kept, setKept] = useState<{ title: string; lines: string[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const ids = items.map((item) => item.id);
  const from = vaults.filter((vault) => items.some((item) => item.vaultId === vault.id)).map((vault) => vault.name);

  const addFavorites = () => {
    backend.setFavorites(ids, true).then(
      () => {
        notify(t('select.favorites'));
        onDone();
      },
      (error: unknown) => {
        if (errorCode(error) === 'invalid') {
          notify(t('detail.favoritesFull'));
        } else {
          fail(error);
        }
      },
    );
  };

  const trash = (going: string[]) => {
    setBusy(true);
    backend
      .trashItems(going)
      .then((result) => {
        if (result.kept.length > 0) {
          setKept({ title: t('trashItems.partial'), lines: result.kept.map((item) => `„${item.title}“: ${t(`error.${item.code}`)}`) });
          onKept();
          return;
        }
        notify(tp('trashItems.done', going.length));
        onDone();
      }, fail)
      .finally(() => {
        setBusy(false);
      });
  };

  const staying = (stays: Leaving['stays']) => stays.map((item) => `„${item.title}“: ${t(`stay.${item.reason}`)}`);

  /** A single item goes without a question, like in the item view: it comes back with one click. */
  const askTrash = () => {
    setKept(null);
    if (ids.length === 1) {
      trash(ids);
      return;
    }
    backend.planTrash(ids).then((plan) => {
      if (plan.items.length === 0) {
        setKept({ title: t('trashItems.nothing'), lines: staying(plan.stays) });
        return;
      }
      const sources = plan.sources.map((s) => t('trashItems.source', { count: s.count, vault: s.name }));
      ask({
        title: tp('trashItems.title', plan.items.length),
        body: t('trashItems.sources', { sources: list(sources) }),
        details: (
          <div className="flex flex-col gap-2 text-[13px]">
            {plan.losers.length > 0 && <p className="m-0">{tp('trashItems.losers', plan.losers.length, { names: list(plan.losers) })}</p>}
            {plan.stays.length > 0 && (
              <p className="m-0 text-muted">
                {t('transfer.stays')} {staying(plan.stays).join(', ')}
              </p>
            )}
          </div>
        ),
        confirm: t('trashItems.confirm', { count: plan.items.length }),
        onConfirm: () => {
          trash(plan.items);
        },
      });
    }, fail);
  };

  const idle = busy || items.length === 0;
  return (
    <div className="m-auto flex w-full max-w-sm flex-col gap-3 p-6 text-center">
      <h2 className="m-0 text-base font-semibold">{tp('select.title', items.length)}</h2>
      <p className="m-0 line-clamp-4 text-sm text-muted">
        {items.length === 0
          ? t('select.none')
          : `${items.map((item) => item.title).join(', ')} · ${t('select.from', { vaults: list(quoted(from)) })}`}
      </p>
      {kept !== null && (
        <div role="alert" className="text-left">
          <Note tone="warn" icon="alert" title={kept.title}>
            {kept.lines.map((line) => (
              <p key={line} className="m-0">
                {line}
              </p>
            ))}
          </Note>
        </div>
      )}
      <Button variant="primary" disabled={idle} onClick={onTransfer}>
        <Icon name="move" />
        {t('transfer.open')}
      </Button>
      <Button disabled={idle} onClick={addFavorites}>
        <Icon name="star" />
        {t('detail.favorite')}
      </Button>
      <Button disabled={idle} onClick={askTrash}>
        <Icon name="trash" />
        {t('detail.trash')}
      </Button>
      {dialog}
    </div>
  );
}
