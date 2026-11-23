import { useCallback, useId, useState, type KeyboardEvent, type ReactNode } from 'react';
import { useAppInfo, useBackend } from '../backend/context';
import type { ItemSummary, VaultSummary } from '../backend/types';
import { Avatar, VaultDot } from '../components/common';
import { Icon, type IconName } from '../components/icons';
import { useToast } from '../components/toast';
import { Kbd } from '../components/ui/badge';
import { Dialog, DialogContent } from '../components/ui/dialog';
import { useI18n, type MessageKey } from '../i18n';
import { cn } from '../lib/cn';
import { hasMod, shortcutLabel } from '../lib/keys';
import { useAsync } from '../lib/useAsync';
import { errorCode } from '../backend/types';

export type PaletteAction = 'new' | 'lock' | 'security' | 'all';

const ACTIONS: readonly { action: PaletteAction; icon: IconName; label: MessageKey; key: string | null }[] = [
  { action: 'new', icon: 'plus', label: 'palette.action.new', key: 'N' },
  { action: 'all', icon: 'all', label: 'palette.action.all', key: null },
  { action: 'security', icon: 'shield', label: 'palette.action.security', key: null },
  { action: 'lock', icon: 'lock', label: 'palette.action.lock', key: 'L' },
];

const MAX_ITEMS = 8;

type Entry =
  | { kind: 'action'; action: PaletteAction; icon: IconName; label: string; key: string | null }
  | { kind: 'item'; item: ItemSummary; vault: string }
  | { kind: 'vault'; vault: VaultSummary };

export interface CommandPaletteProps {
  open: boolean;
  vaults: VaultSummary[];
  onOpenChange: (open: boolean) => void;
  onAction: (action: PaletteAction) => void;
  onItem: (itemId: string) => void;
  onVault: (vaultId: string) => void;
}

/** Keyboard-first palette: type, move with ↑/↓, run with ↵, copy an item's password with Mod+C, close with Esc. */
export function CommandPalette({ open, onOpenChange, ...props }: CommandPaletteProps) {
  const { t } = useI18n();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {open && (
        <DialogContent title={t('palette.title')} description={t('palette.description')} hideHeader>
          <PaletteBody {...props} close={() => { onOpenChange(false); }} />
        </DialogContent>
      )}
    </Dialog>
  );
}

function PaletteBody({ vaults, onAction, onItem, onVault, close }: Omit<CommandPaletteProps, 'open' | 'onOpenChange'> & { close: () => void }) {
  const { t } = useI18n();
  const backend = useBackend();
  const { platform } = useAppInfo();
  const notify = useToast();
  const id = useId();
  const [query, setQuery] = useState('');
  const [active, setActive] = useState({ query: '', index: 0 });

  const load = useCallback(
    () => backend.listItems({ scope: { kind: 'all' }, text: query, filter: 'all' }),
    [backend, query],
  );
  const { state } = useAsync(load);

  const needle = query.trim().toLocaleLowerCase();
  const matches = (text: string) => text.toLocaleLowerCase().includes(needle);
  const vaultName = new Map(vaults.map((vault) => [vault.id, vault.name]));
  const items = state.status === 'ok' ? state.data.slice(0, MAX_ITEMS) : [];

  const groups: { label: string; entries: Entry[] }[] = [
    {
      label: t('palette.group.actions'),
      entries: ACTIONS.filter((a) => matches(t(a.label))).map((a) => ({ kind: 'action', ...a, label: t(a.label) })),
    },
    {
      label: t('palette.group.items'),
      entries: items.map((item) => ({ kind: 'item', item, vault: vaultName.get(item.vaultId) ?? '' })),
    },
    {
      label: t('palette.group.vaults'),
      entries: vaults.filter((vault) => matches(vault.name)).map((vault) => ({ kind: 'vault', vault })),
    },
  ];
  const entries = groups.flatMap((group) => group.entries);
  const index = active.query === query ? Math.min(active.index, entries.length - 1) : 0;
  const current = entries[index];

  const run = (entry: Entry) => {
    close();
    switch (entry.kind) {
      case 'action':
        onAction(entry.action);
        return;
      case 'item':
        onItem(entry.item.id);
        return;
      case 'vault':
        onVault(entry.vault.id);
    }
  };

  const copy = (item: ItemSummary) => {
    if (item.copyFieldId === null) {
      return;
    }
    close();
    backend.copyField(item.id, item.copyFieldId).then(
      (result) => {
        notify(t('detail.copied', { label: t('kind.password'), seconds: result.clearsAfterSeconds }));
      },
      (error: unknown) => {
        notify(t(`error.${errorCode(error)}`));
      },
    );
  };

  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    const move = (to: number) => {
      event.preventDefault();
      setActive({ query, index: (to + entries.length) % entries.length });
    };
    if (current === undefined) {
      return;
    }
    switch (event.key) {
      case 'ArrowDown':
        move(index + 1);
        return;
      case 'ArrowUp':
        move(index - 1);
        return;
      case 'PageDown':
        move(entries.length - 1);
        return;
      case 'PageUp':
        move(0);
        return;
      case 'Enter':
        event.preventDefault();
        run(current);
        return;
    }
    const copyShortcut = event.key === 'c' && hasMod(event, platform);
    if (copyShortcut && current.kind === 'item') {
      event.preventDefault();
      copy(current.item);
    }
  };

  const offsets = groups.map((_, g) => groups.slice(0, g).reduce((sum, group) => sum + group.entries.length, 0));
  return (
    <>
      <div className="flex items-center gap-2.5 border-b border-line px-4 py-3.5">
        <Icon name="search" className="text-muted" />
        <input
          role="combobox"
          aria-label={t('palette.title')}
          aria-expanded={current !== undefined}
          aria-controls={`${id}-list`}
          aria-autocomplete="list"
          aria-activedescendant={current === undefined ? undefined : `${id}-${index}`}
          placeholder={t('palette.placeholder')}
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
          }}
          onKeyDown={onKeyDown}
          spellCheck={false}
          autoComplete="off"
          className="min-w-0 flex-1 border-0 bg-transparent text-base text-ink outline-none placeholder:text-faint"
        />
      </div>
      {/* Without results the container is not a listbox (an empty listbox is invalid ARIA). */}
      <div
        id={`${id}-list`}
        role={current === undefined ? undefined : 'listbox'}
        aria-label={current === undefined ? undefined : t('palette.results')}
        className="max-h-[50vh] overflow-y-auto p-1.5"
      >
        {current === undefined && <p className="m-0 px-3 py-6 text-center text-sm text-muted">{t('palette.empty')}</p>}
        {groups.map((group, g) =>
          group.entries.length === 0 ? null : (
            <div key={group.label} role="group" aria-labelledby={`${id}-g${g}`}>
              <div id={`${id}-g${g}`} role="presentation" className="px-3 pt-2 pb-0.5 text-[11px] tracking-[.06em] text-faint uppercase">
                {group.label}
              </div>
              {group.entries.map((entry, e) => {
                const at = (offsets[g] as number) + e;
                return (
                  <Option
                    key={at}
                    id={`${id}-${at}`}
                    selected={at === index}
                    onHover={() => {
                      setActive({ query, index: at });
                    }}
                    onRun={() => {
                      run(entry);
                    }}
                  >
                    <EntryContent entry={entry} selected={at === index} />
                  </Option>
                );
              })}
            </div>
          ),
        )}
      </div>
      <p className="m-0 border-t border-line px-4 py-2 text-xs text-muted">
        {t('palette.hint', { copy: shortcutLabel('C', platform, t) })}
      </p>
    </>
  );
}

function Option({
  id,
  selected,
  onHover,
  onRun,
  children,
}: {
  id: string;
  selected: boolean;
  onHover: () => void;
  onRun: () => void;
  children: ReactNode;
}) {
  return (
    // The combobox input owns keyboard interaction (aria-activedescendant); options only react to the pointer.
    <div
      id={id}
      role="option"
      aria-selected={selected}
      tabIndex={-1}
      onMouseMove={onHover}
      onClick={onRun}
      className={cn('flex cursor-pointer items-center gap-2.5 rounded-lg px-3 py-[9px]', selected && 'bg-sel')}
    >
      {children}
    </div>
  );
}

function EntryContent({ entry, selected }: { entry: Entry; selected: boolean }) {
  const { t } = useI18n();
  const { platform } = useAppInfo();
  switch (entry.kind) {
    case 'action':
      return (
        <>
          <Icon name={entry.icon} className="text-muted" />
          <span className="flex-1">{entry.label}</span>
          {entry.key !== null && <Kbd>{shortcutLabel(entry.key, platform, t)}</Kbd>}
        </>
      );
    case 'item':
      return (
        <>
          <Avatar title={entry.item.title} size="sm" />
          <span className="min-w-0 flex-1 truncate">
            {entry.item.title} <small className="text-muted">{entry.vault}</small>
          </span>
          {selected && entry.item.copyFieldId !== null && <Kbd>{shortcutLabel('C', platform, t)}</Kbd>}
        </>
      );
    case 'vault':
      return (
        <>
          <VaultDot color={entry.vault.color} />
          <span className="flex-1">{t('palette.vault', { name: entry.vault.name })}</span>
        </>
      );
  }
}
