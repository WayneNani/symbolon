import { useCallback, useState } from 'react';
import { useBackend } from '../backend/context';
import {
  ITEM_TYPES,
  OPAQUE_PATHS,
  type DiffEntry,
  type DiffKind,
  type FieldKind,
  type ItemDetail,
  type ItemHistory,
  type ItemType,
  type SignInKind,
} from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { Icon } from '../components/icons';
import { useFailure } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { useI18n, type I18n, type MessageKey } from '../i18n';
import { cn } from '../lib/cn';
import { useAsync } from '../lib/useAsync';
import { useReveal } from '../lib/useReveal';
import { VersionActions } from './VersionActions';

export interface HistoryDialogProps {
  item: ItemDetail;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The item's vault is writable: an older version can be restored (HI-8). */
  writable: boolean;
  /** Called after a version was restored. */
  onRestored: () => void;
}

/**
 * The verified versions of an item and the changes from a chosen older version to the current one (spec 04 §6).
 * The backend computes the diff; secret values arrive masked and are revealed per entry only on request (HI-7).
 */
export function HistoryDialog({ item, open, onOpenChange, writable, onRestored }: HistoryDialogProps) {
  const { t } = useI18n();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {open && (
        <DialogContent
          title={t('history.title', { title: item.title })}
          description={t('history.description')}
          className="w-[min(720px,calc(100vw-32px))]"
        >
          {/* Keyed by the version count: a new version (edit, attachment) reloads the history. */}
          <History key={item.versions} itemId={item.id} writable={writable} onRestored={onRestored} />
          <div className="flex justify-end border-t border-line px-[18px] py-3">
            <DialogClose asChild>
              <Button>{t('history.close')}</Button>
            </DialogClose>
          </div>
        </DialogContent>
      )}
    </Dialog>
  );
}

function History({ itemId, writable, onRestored }: { itemId: string; writable: boolean; onRestored: () => void }) {
  const backend = useBackend();
  const load = useCallback(() => backend.getHistory(itemId), [backend, itemId]);
  const { state, reload } = useAsync(load);
  return (
    <div className="flex min-h-0 flex-col gap-3 overflow-y-auto px-[18px] py-3.5">
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && <Versions itemId={itemId} history={state.data} writable={writable} onRestored={onRestored} />}
    </div>
  );
}

function Versions({
  itemId,
  history,
  writable,
  onRestored,
}: {
  itemId: string;
  history: ItemHistory;
  writable: boolean;
  onRestored: () => void;
}) {
  const { t } = useI18n();
  const [selected, setSelected] = useState<number | null>(null);
  const current = history.versions.find((version) => version.current)?.rev ?? 0;

  return (
    <>
      {history.withheld && (
        <p role="alert" className="m-0 flex items-start gap-2 rounded-[10px] bg-warn-soft px-3 py-2.5 text-[13px] text-warn">
          <Icon name="alert" className="mt-0.5" />
          {t('history.withheld')}
        </p>
      )}
      <section aria-labelledby="history-versions">
        <h3 id="history-versions" className="m-0 mb-1 text-sm font-semibold">
          {t('history.versions')}
        </h3>
        <ul className="m-0 list-none rounded-xl border border-line p-0">
          {history.versions.map((version) => (
            <li
              key={version.rev}
              className={cn(
                'flex flex-wrap items-center gap-2 border-b border-line px-3 py-2 last:border-b-0',
                version.rev === selected && 'bg-sel',
              )}
            >
              <b>{t('history.version', { rev: version.rev })}</b>
              {version.current && <Badge tone="accent">{t('history.current')}</Badge>}
              <span className="text-muted">
                {t(`history.change.${version.change}`)} · {t('history.by', { by: version.by })}
              </span>
              <span className="flex min-w-0 flex-1 flex-wrap gap-1">
                {version.changedPaths.map((path) => (
                  <Badge key={path}>{t(`diff.path.${path}`)}</Badge>
                ))}
              </span>
              {!version.current && (
                <Button
                  size="sm"
                  aria-pressed={version.rev === selected}
                  aria-label={t('history.compareLabel', { rev: version.rev })}
                  onClick={() => {
                    setSelected(version.rev);
                  }}
                >
                  {t('history.compare')}
                </Button>
              )}
            </li>
          ))}
        </ul>
      </section>
      {selected === null ? (
        <p className="m-0 text-sm text-muted">{t('history.pick')}</p>
      ) : (
        // Keyed by the pair: choosing another version drops every revealed value.
        <>
          <Diff key={selected} itemId={itemId} fromRev={selected} toRev={current} />
          <VersionActions key={`actions-${String(selected)}`} itemId={itemId} rev={selected} writable={writable} onRestored={onRestored} />
        </>
      )}
    </>
  );
}

const kindSymbol: Record<DiffKind, string> = { added: '+', removed: '−', changed: '~' };
const kindTone: Record<DiffKind, string> = { added: 'text-ok', removed: 'text-bad', changed: 'text-warn' };
/** The trash marker has no values: added means moved to the trash, removed means restored. */
const trashText: Record<DiffKind, MessageKey> = {
  added: 'history.change.trashed',
  removed: 'history.change.restored',
  changed: 'diff.kind.changed',
};

interface Revealed {
  old: string | null;
  new: string | null;
}

function Diff({ itemId, fromRev, toRev }: { itemId: string; fromRev: number; toRev: number }) {
  const { t } = useI18n();
  const backend = useBackend();
  const load = useCallback(() => backend.getDiff(itemId, fromRev, toRev), [backend, itemId, fromRev, toRev]);
  const { state, reload } = useAsync(load);
  const reveal = useReveal<Revealed>();

  return (
    <section aria-labelledby="history-diff">
      <h3 id="history-diff" className="m-0 mb-1 text-sm font-semibold">
        {t('history.diffTitle', { from: fromRev, to: toRev })}
      </h3>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' &&
        (state.data.length === 0 ? (
          <p className="m-0 text-sm text-muted">{t('history.noChanges')}</p>
        ) : (
          <ul className="m-0 list-none rounded-xl border border-line p-0">
            {state.data.map((entry) => (
              <DiffRow
                key={entry.id}
                entry={entry}
                revealed={reveal.values.get(entry.id)}
                onReveal={() => {
                  return backend.revealDiffValue(itemId, fromRev, toRev, entry.id).then((values) => {
                    reveal.show(entry.id, values);
                  });
                }}
                onHide={() => {
                  reveal.hide(entry.id);
                }}
              />
            ))}
          </ul>
        ))}
    </section>
  );
}

function pathLabel(entry: DiffEntry, t: I18n['t']): string {
  if (entry.label !== null) {
    return entry.label;
  }
  if (entry.path === 'signin') {
    return t(`signin.kind.${entry.fieldKind as SignInKind}`);
  }
  return entry.fieldKind === null ? t(`diff.path.${entry.path}`) : t(`kind.${entry.fieldKind as FieldKind}`);
}

function isItemType(value: string): value is ItemType {
  return (ITEM_TYPES as readonly string[]).includes(value);
}

/** Display text of a value: item types are translated, everything else is shown as it is (as text). */
function display(entry: DiffEntry, value: string, t: I18n['t']): string {
  return entry.path === 'type' && isItemType(value) ? t(`type.${value}`) : value;
}

function DiffRow({
  entry,
  revealed,
  onReveal,
  onHide,
}: {
  entry: DiffEntry;
  revealed: Revealed | undefined;
  onReveal: () => Promise<void>;
  onHide: () => void;
}) {
  const { t } = useI18n();
  const fail = useFailure();
  const label = pathLabel(entry, t);
  // These changes are never revealed (the backend rejects it); only the fact of the change is shown.
  const hidden = OPAQUE_PATHS.has(entry.path);
  const shown = revealed !== undefined;

  const value = () => {
    if (hidden) {
      return t('diff.secretChanged');
    }
    if (entry.path === 'trashed') {
      return t(trashText[entry.kind]);
    }
    if (entry.secret && !shown) {
      return (
        <>
          <span aria-hidden="true">••••••••</span>
          <span className="sr-only">{t('detail.concealed')}</span>
        </>
      );
    }
    return <Values entry={entry} values={revealed ?? entry} />;
  };

  const toggle = () => {
    if (shown) {
      onHide();
      return;
    }
    onReveal().catch(fail);
  };

  return (
    <li className="grid grid-cols-[20px_140px_1fr_auto] items-center gap-2 border-b border-line px-3 py-2 last:border-b-0">
      <span aria-hidden="true" className={cn('font-mono font-bold', kindTone[entry.kind])}>
        {kindSymbol[entry.kind]}
      </span>
      <span className="min-w-0 truncate text-[12.5px] text-muted">
        {label}
        <span className="sr-only"> {t(`diff.kind.${entry.kind}`)}</span>
      </span>
      <span className={cn('min-w-0 break-all whitespace-pre-wrap', entry.secret && 'font-mono text-[13.5px]')}>
        {value()}
      </span>
      <span>
        {entry.secret && !hidden && (
          <Button
            size="sm"
            aria-pressed={shown}
            aria-label={shown ? t('detail.hideLabel', { label }) : t('detail.showLabel', { label })}
            onClick={toggle}
          >
            {shown ? t('detail.hide') : t('detail.show')}
          </Button>
        )}
      </span>
    </li>
  );
}

/** Old value (struck through) → new value, as text nodes only. */
function Values({ entry, values }: { entry: DiffEntry; values: Revealed }) {
  const { t } = useI18n();
  return (
    <>
      {values.old !== null && <del className="text-muted">{display(entry, values.old, t)}</del>}
      {values.old !== null && values.new !== null && (
        <>
          <span aria-hidden="true"> → </span>
          <span className="sr-only"> {t('diff.to')} </span>
        </>
      )}
      {values.new !== null && <ins className="no-underline">{display(entry, values.new, t)}</ins>}
    </>
  );
}
