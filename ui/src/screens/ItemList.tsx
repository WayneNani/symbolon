import { Fragment, useEffect, type KeyboardEvent } from 'react';
import { useAppInfo } from '../backend/context';
import { LIST_FILTERS, type ItemBadge, type ItemSummary, type ListFilter } from '../backend/types';
import { EmptyState, ErrorState, LoadingState } from '../components/common';
import { Icon } from '../components/icons';
import { SiteIcon } from '../components/SiteIcon';
import { Badge, type Tone } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { cn } from '../lib/cn';
import { hasMod } from '../lib/keys';
import type { AsyncState } from '../lib/useAsync';
import type { Selection } from './useSelection';

const badgeTone: Record<ItemBadge, Tone> = {
  passkey: 'ok',
  '2fa': 'neutral',
  shared: 'neutral',
  exposed: 'bad',
  reused: 'warn',
  weak: 'warn',
  old: 'warn',
};

const arrowSteps: Readonly<Partial<Record<string, number>>> = { ArrowDown: 1, ArrowUp: -1 };

export interface ItemListProps {
  heading: string;
  items: AsyncState<ItemSummary[]>;
  searchText: string;
  filter: ListFilter;
  selectedId: string | null;
  canCreate: boolean;
  onFilter: (filter: ListFilter) => void;
  onSelect: (itemId: string) => void;
  onNew: () => void;
  /** Opens who holds the vault; left out for lists of several vaults. */
  onAccess?: (() => void) | undefined;
  onRetry: () => void;
  selection: Selection;
  /** Website icons (base64 PNG) by item id (spec/19 IC-12); items without one show the letter avatar. */
  icons?: Readonly<Record<string, string>>;
}

export function ItemList(props: ItemListProps) {
  const { t } = useI18n();
  const { items, selection } = props;
  const selecting = selection.picked !== null;
  useSelectionKeys(selection);
  return (
    <section aria-labelledby="list-heading" className="flex min-h-0 flex-col overflow-hidden border-r border-line bg-panel">
      {selecting ? <SelectionHeader selection={selection} /> : <div className="flex items-center gap-2 border-b border-line px-3.5 py-3">
        <h2 id="list-heading" className="m-0 truncate text-[15px] font-semibold">
          {props.heading}
        </h2>
        {items.status === 'ok' && (
          <span className="rounded-full border border-line bg-side px-2 text-xs text-muted">{items.data.length}</span>
        )}
        {props.onAccess !== undefined && (
          <Button size="sm" className="ml-auto" aria-label={t('sharing.open.label', { vault: props.heading })} onClick={props.onAccess}>
            <Icon name="users" className="size-3" />
            {t('sharing.open')}
          </Button>
        )}
        <Button
          variant="primary"
          size="sm"
          className={props.onAccess === undefined ? 'ml-auto' : ''}
          aria-label={t('list.newLabel')}
          disabled={!props.canCreate}
          onClick={props.onNew}
        >
          <Icon name="plus" className="size-3" />
          {t('list.new')}
        </Button>
      </div>}
      <div role="group" aria-label={t('list.filter')} className="flex flex-wrap gap-1.5 border-b border-line px-3.5 py-2.5">
        {LIST_FILTERS.map((filter) => (
          <button
            key={filter}
            type="button"
            aria-pressed={props.filter === filter}
            onClick={() => {
              props.onFilter(filter);
            }}
            className={cn(
              'rounded-full border px-2 py-0.5 text-xs whitespace-nowrap',
              props.filter === filter
                ? 'border-transparent bg-accent-soft font-semibold text-accent'
                : 'border-line bg-side text-muted',
            )}
          >
            {t(`filter.${filter}`)}
          </button>
        ))}
        {!selecting && items.status === 'ok' && items.data.length > 0 && (
          <Button size="sm" className="ml-auto" onClick={selection.start}>
            {t('select.start')}
          </Button>
        )}
      </div>
      <Body {...props} />
    </section>
  );
}

/** Ctrl+A selects every item the list shows, Escape ends the selection; not in text fields and dialogs, which have their own. */
function useSelectionKeys({ picked, all, end }: Selection) {
  const selecting = picked !== null;
  const { platform } = useAppInfo();
  useEffect(() => {
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      const run = event.key === 'Escape' && selecting ? end : event.key === 'a' && hasMod(event, platform) ? all : undefined;
      if (run === undefined || event.defaultPrevented || (event.target as Element).closest('input, textarea, [role=dialog]') !== null) {
        return;
      }
      event.preventDefault();
      run();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [platform, selecting, all, end]);
}

/** The box of a list row; the row itself is the control. */
function Tick({ on }: { on: boolean | 'mixed' }) {
  return (
    <span
      aria-hidden="true"
      className={cn(
        'grid size-4 flex-none place-items-center rounded border',
        on === false ? 'border-muted bg-panel' : 'border-transparent bg-accent text-accent-ink',
      )}
    >
      {on === true && <Icon name="check" className="size-3" />}
      {on === 'mixed' && <span className="h-0.5 w-2 bg-current" />}
    </span>
  );
}

function SelectionHeader({ selection: { picked, shown, dropped, all, none, end } }: { selection: Selection }) {
  const { t, tp } = useI18n();
  const count = (picked as ReadonlySet<string>).size;
  const state = count > 0 && count === shown ? true : count > 0 && 'mixed';
  return (
    <div className="border-b border-line px-3.5 py-3">
      <div className="flex items-center gap-2">
        <button type="button" role="checkbox" aria-checked={state} aria-label={t('select.all')} onClick={state === true ? none : all}>
          <Tick on={state} />
        </button>
        <h2 id="list-heading" className="m-0 truncate text-[15px] font-semibold">
          {t('select.count', { count })}
        </h2>
        <Button size="sm" className="ml-auto" onClick={end}>
          {t('select.end')}
        </Button>
      </div>
      <p role="status" className={cn('m-0 text-xs text-warn', dropped > 0 && 'mt-1.5')}>
        {dropped > 0 && tp('select.dropped', dropped)}
      </p>
    </div>
  );
}

function Body({ items, searchText, selectedId, canCreate, onSelect, onNew, onRetry, icons, selection }: ItemListProps) {
  const { t } = useI18n();
  if (items.status === 'loading') {
    return <LoadingState />;
  }
  if (items.status === 'error') {
    return <ErrorState code={items.code} onRetry={onRetry} />;
  }
  if (items.data.length === 0) {
    return searchText.trim() === '' ? (
      <EmptyState icon="plus" title={t('list.empty.title')} body={t('list.empty.body')}>
        {canCreate && (
          <Button variant="primary" onClick={onNew}>
            {t('list.newLabel')}
          </Button>
        )}
      </EmptyState>
    ) : (
      <EmptyState icon="search" title={t('list.noResults.title')} body={t('list.noResults.body', { query: searchText })} />
    );
  }

  const { picked, toggle } = selection;
  /** The row is marked: open, or picked while selecting. */
  const marked = (id: string) => (picked === null ? id === selectedId : picked.has(id));

  /** Arrow keys move through the list and open the item, like a native list view; while selecting they only move. */
  const onKeyDown = (event: KeyboardEvent<HTMLUListElement>) => {
    const step = arrowSteps[event.key];
    if (step === undefined) {
      return;
    }
    event.preventDefault();
    const buttons = Array.from(event.currentTarget.querySelectorAll('button'));
    const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
    const next = buttons[Math.min(buttons.length - 1, Math.max(0, index + step))] as HTMLButtonElement;
    next.focus();
    if (picked === null) {
      next.click();
    }
  };

  return (
    <ul className="m-0 min-h-0 flex-1 list-none overflow-y-auto p-0" onKeyDown={onKeyDown}>
      {items.data.map((item) => (
        <li key={item.id}>
          <button
            type="button"
            {...(picked === null
              ? { 'aria-current': marked(item.id) ? 'true' : undefined }
              : { role: 'checkbox', 'aria-checked': marked(item.id) })}
            onClick={() => {
              (picked === null ? onSelect : toggle)(item.id);
            }}
            className={cn(
              'flex w-full items-center gap-[11px] border-b border-line px-3.5 py-2.5 text-left',
              marked(item.id) ? 'bg-sel' : 'hover:bg-side',
            )}
          >
            {picked !== null && <Tick on={marked(item.id)} />}
            <SiteIcon title={item.title} png={icons?.[item.id]} />
            <span className="min-w-0 flex-1">
              <span className="block truncate font-semibold">
                {item.title}
                {item.favorite && (
                  <>
                    {' '}
                    <Icon name="star" className="inline size-3 fill-current text-warn" />
                    <span className="sr-only">{t('list.favorite')}</span>
                  </>
                )}
              </span>
              {' '}
              <span className="block truncate text-[12.5px] text-muted">
                {item.type === null ? t('list.unsupported') : item.subtitle}
              </span>
            </span>{' '}
            <span className="flex gap-1">
              {item.badges.map((badge) => (
                <Fragment key={badge}>
                  {' '}
                  <Badge tone={badgeTone[badge]}>{t(`badge.${badge}`)}</Badge>
                </Fragment>
              ))}
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}
