import { useCallback, useEffect, useRef, useState } from 'react';
import { useAppInfo, useBackend } from '../backend/context';
import type { ContactsBackend } from '../backend/contacts-types';
import type { SharingBackend } from '../backend/sharing-types';
import type { AdminBackend, ListFilter, ListScope, VaultSummary } from '../backend/types';
import { EmptyState } from '../components/common';
import { Icon } from '../components/icons';
import { useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { cn } from '../lib/cn';
import { hasMod, shortcutLabel } from '../lib/keys';
import { useAsync } from '../lib/useAsync';
import { AccessView } from './AccessView';
import { AdminView } from './AdminView';
import { CommandPalette, type PaletteAction } from './CommandPalette';
import { ItemDetailView } from './ItemDetail';
import { ItemEditor, type EditorMode } from './ItemEditor';
import { ItemList } from './ItemList';
import { NewVaultDialog } from './NewVaultDialog';
import { SecurityCenter } from './SecurityCenter';
import { AgentsSection } from './AgentsView';
import { AlertsView } from './AlertsView';
import { BrowserExtensionsSection } from './BrowserExtensionsView';
import { LinksSection } from './LinksView';
import { ImportSection } from './ImportView';
import { ContactsSection } from './ContactsView';
import { SettingsSection } from './SettingsView';
import { KeyAuthorityOffer } from './SecurityKeyCard';
import { BrowserPairMount } from './BrowserPairDialog';
import { PasskeyMount } from './PasskeyDialog';
import { IconSettingsSection } from './IconSettingsView';
import { SshAgentSection } from './SshAgentView';
import { SshConfirmMount } from './SshConfirmDialog';
import { AgentApprovalMount } from './AgentApprovalDialog';
import { Sidebar, type View } from './Sidebar';
import { SyncStatusLine } from './SyncStatus';
import { WaitingVaultsSection } from './WaitingVaultsView';
import { SelectionPanel } from './SelectionPanel';
import { TransferDialog } from './TransferDialog';
import { useSelection } from './useSelection';
import { TrashView } from './TrashView';
import { useItemIcons } from './useItemIcons';

const ALL_SCOPE: ListScope = { kind: 'all' };
const ALL: View = { kind: 'items', scope: ALL_SCOPE };

/** The unlocked app: sidebar, item list, item view, trash, security center, palette and editor. */
export function MainView({ onInterrupted }: { onInterrupted: (what: 'move' | 'copy') => void }) {
  const { t } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const { platform } = useAppInfo();
  const [view, setView] = useState<View>(ALL);
  /** The place of ways to sign in that an item led to. */
  const [place, setPlace] = useState<string | null>(null);
  const [filter, setFilter] = useState<ListFilter>('all');
  const [searchText, setSearchText] = useState('');
  const [selected, setSelected] = useState<string | null>(null);
  const [revision, setRevision] = useState(0);
  const [palette, setPalette] = useState(false);
  const [editor, setEditor] = useState<EditorMode | null>(null);
  // 05 §1.1 step 7: "later" hides the offer until the next unlock (MainView mounts anew).
  const [newVault, setNewVault] = useState(false);
  const [offerLater, setOfferLater] = useState(false);
  const searchRef = useRef<HTMLInputElement>(null);

  // Stable while the view does not change (ALL_SCOPE is a constant), so it can be a hook dependency.
  const scope: ListScope = view.kind === 'items' ? view.scope : ALL_SCOPE;

  const loadOverview = useCallback(() => backend.getOverview(), [backend]);
  const overview = useAsync(loadOverview);
  const loadItems = useCallback(
    () => backend.listItems({ scope, text: searchText, filter }),
    [backend, scope, searchText, filter],
  );
  const items = useAsync(loadItems);
  const selection = useSelection(items.state);
  const picked =
    selection.picked === null || items.state.status !== 'ok'
      ? null
      : items.state.data.filter((item) => selection.picked?.has(item.id));
  /** The items of the dialog that moves or copies. */
  const [transfer, setTransfer] = useState<{ id: string; title: string; vaultId: string }[] | null>(null);
  const itemIcons = useItemIcons(backend.icons, items.state);

  const vaults: VaultSummary[] = overview.state.status === 'ok' ? overview.state.data.vaults : [];
  const tags = overview.state.status === 'ok' ? overview.state.data.tags.map(({ name }) => name) : [];
  const places = overview.state.status === 'ok' ? overview.state.data.places : [];
  // A transparency alarm or an open break-glass request: a banner on every view until it is resolved.
  const alarm = overview.state.status === 'ok' && overview.state.data.alarm;
  // The settings show the keys themselves; leaving them mounts the offer anew, which reloads it.
  const keyOffer = backend.securityKey !== undefined && !offerLater && view.kind !== 'settings';
  const canCreate = vaults.some((vault) => vault.writable);
  const scopedVault = scope.kind === 'vault' ? vaults.find((vault) => vault.id === scope.vaultId) : undefined;
  const headings: Record<ListScope['kind'], string> = {
    all: t('nav.all'),
    favorites: t('nav.favorites'),
    recent: t('nav.recent'),
    vault: scopedVault?.name ?? '',
    tag: scope.kind === 'tag' ? `# ${scope.tag}` : '',
  };

  const lock = useCallback(() => {
    void backend.lock();
  }, [backend]);
  const create = useCallback(() => {
    setEditor({ kind: 'create', vaultId: scope.kind === 'vault' ? scope.vaultId : null });
  }, [scope]);

  const refresh = () => {
    overview.reload();
    items.reload();
  };

  /** After an action on items: what was open or picked may be gone. */
  const leaveItems = () => {
    selection.end();
    setSelected(null);
  };

  const openItem = (itemId: string) => {
    setView((current) => (current.kind === 'items' ? current : ALL));
    selection.end();
    setSelected(itemId);
  };

  const runAction = (action: PaletteAction) => {
    const actions: Record<PaletteAction, () => void> = {
      new: create,
      lock,
      security: () => {
        setView({ kind: 'security' });
      },
      all: () => {
        setView(ALL);
      },
    };
    actions[action]();
  };

  useEffect(() => {
    const shortcuts: Partial<Record<string, () => void>> = {
      k: () => {
        setPalette((open) => !open);
      },
      l: lock,
      n: create,
      f: () => {
        searchRef.current?.focus();
      },
    };
    const onKeyDown = (event: KeyboardEvent) => {
      const run = hasMod(event, platform) ? shortcuts[event.key.toLowerCase()] : undefined;
      if (run === undefined) {
        return;
      }
      event.preventDefault();
      run();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [platform, lock, create]);

  return (
    <div className="grid min-h-0 flex-1 grid-cols-[230px_1fr]">
      <Sidebar
        overview={overview.state}
        view={view}
        searchText={searchText}
        searchRef={searchRef}
        onSearch={(text) => {
          setSearchText(text);
          setView((current) => (current.kind === 'items' ? current : ALL));
        }}
        onView={(next) => {
          setPlace(null);
          setView(next);
        }}
        onPalette={() => {
          setPalette(true);
        }}
        onLock={lock}
        onNewVault={
          backend.sharing === undefined
            ? undefined
            : () => {
                setNewVault(true);
              }
        }
        footer={
          <SyncStatusLine
            onSynced={() => {
              refresh();
              itemIcons.refresh();
            }}
          />
        }
      />
      <main
        className={cn(
          'grid min-h-0',
          view.kind === 'items' && 'grid-cols-[330px_1fr]',
          alarm && 'grid-rows-[auto_1fr]',
        )}
      >
        {alarm && (
          <div
            role="alert"
            className={cn('flex items-center gap-2.5 bg-bad-soft px-[22px] py-2 text-[13px] text-bad', view.kind === 'items' && 'col-span-2')}
          >
            <Icon name="alert" />
            <p className="m-0 min-w-0 flex-1 font-semibold">{t('alerts.banner')}</p>
            {view.kind !== 'alerts' && (
              <Button
                size="sm"
                onClick={() => {
                  setView({ kind: 'alerts' });
                }}
              >
                {t('alerts.banner.open')}
              </Button>
            )}
          </div>
        )}
        {view.kind === 'alerts' && <AlertsView onChanged={overview.reload} />}
        {view.kind === 'security' && <SecurityCenter place={place} onOpenItem={openItem} onChanged={overview.reload} />}
        {view.kind === 'admin' && <AdminView admin={backend.admin as AdminBackend} />}
        {view.kind === 'access' && (
          <AccessView
            sharing={backend.sharing as SharingBackend}
            contacts={backend.contacts as ContactsBackend}
            vaultId={view.vaultId}
            onBack={() => {
              setView({ kind: 'items', scope: { kind: 'vault', vaultId: view.vaultId } });
            }}
            onChanged={refresh}
          />
        )}
        {view.kind === 'trash' && <TrashView vaults={vaults} onChanged={refresh} />}
        {view.kind === 'ssh' && <SshAgentSection />}
        {view.kind === 'agents' && <AgentsSection onOpenItem={openItem} onChanged={refresh} />}
        {view.kind === 'browser' && <BrowserExtensionsSection />}
        {view.kind === 'icons' && <IconSettingsSection onChanged={itemIcons.refresh} />}
        {view.kind === 'links' && <LinksSection vaults={vaults} onChanged={refresh} />}
        {view.kind === 'import' && <ImportSection vaults={vaults} onChanged={refresh} />}
        {view.kind === 'contacts' && <ContactsSection />}
        {view.kind === 'waiting' && <WaitingVaultsSection onChanged={refresh} />}
        {view.kind === 'settings' && <SettingsSection />}
        {view.kind === 'items' && (
          <>
            <ItemList
              heading={headings[scope.kind]}
              items={items.state}
              icons={itemIcons.icons}
              searchText={searchText}
              filter={filter}
              selectedId={selected}
              canCreate={canCreate}
              onFilter={setFilter}
              onSelect={setSelected}
              onNew={create}
              onAccess={
                scopedVault === undefined || scopedVault.section === 'personal' || backend.sharing === undefined
                  ? undefined
                  : () => {
                      setView({ kind: 'access', vaultId: scopedVault.id });
                    }
              }
              onRetry={items.reload}
              selection={selection}
            />
            <section aria-label={t('detail.label')} className="flex min-h-0 flex-col bg-page">
              {picked !== null ? (
                <SelectionPanel
                  items={picked}
                  vaults={vaults}
                  onTransfer={() => {
                    setTransfer(picked);
                  }}
                  onKept={refresh}
                  onDone={() => {
                    leaveItems();
                    refresh();
                  }}
                />
              ) : selected === null ? (
                <EmptyState
                  icon="search"
                  title={t('detail.none.title')}
                  body={t('detail.none.body', { shortcut: shortcutLabel('K', platform, t) })}
                />
              ) : (
                <ItemDetailView
                  key={`${selected}-${revision}`}
                  itemId={selected}
                  vaults={vaults}
                  onEdit={(item) => {
                    setEditor({ kind: 'edit', item });
                  }}
                  onChanged={refresh}
                  onTag={(tag) => {
                    setSearchText('');
                    setFilter('all');
                    setView({ kind: 'items', scope: { kind: 'tag', tag } });
                  }}
                  onPlace={(name) => {
                    setPlace(name);
                    setView({ kind: 'security' });
                  }}
                  onTransfer={(item) => {
                    setTransfer([item]);
                  }}
                  onTrashed={() => {
                    setSelected(null);
                    refresh();
                  }}
                />
              )}
            </section>
          </>
        )}
      </main>
      <CommandPalette
        open={palette}
        vaults={vaults}
        onOpenChange={setPalette}
        onAction={runAction}
        onItem={openItem}
        onVault={(vaultId) => {
          setView({ kind: 'items', scope: { kind: 'vault', vaultId } });
        }}
      />
      {backend.sharing !== undefined && (
        <NewVaultDialog
          sharing={backend.sharing}
          open={newVault}
          onClose={() => {
            setNewVault(false);
          }}
          onCreated={(vaultId) => {
            setNewVault(false);
            refresh();
            if (transfer !== null) {
              return; // the dialog that asked for it goes on
            }
            setView({ kind: 'items', scope: { kind: 'vault', vaultId } });
          }}
        />
      )}
      {transfer !== null && !newVault && (
        <TransferDialog
          items={transfer}
          vaults={vaults}
          onClose={(done) => {
            setTransfer(null);
            if (done === null) {
              return;
            }
            if (done === 'move') {
              leaveItems();
            }
            selection.end();
            refresh();
          }}
          onNewVault={
            backend.sharing === undefined
              ? undefined
              : () => {
                  setNewVault(true);
                }
          }
          onTrash={() => {
            setTransfer(null);
            leaveItems();
            setView({ kind: 'trash' });
            refresh();
          }}
          onInterrupted={onInterrupted}
        />
      )}
      {keyOffer && (
        <KeyAuthorityOffer
          onLater={() => {
            setOfferLater(true);
          }}
        />
      )}
      <SshConfirmMount />
      <AgentApprovalMount />
      <BrowserPairMount />
      <PasskeyMount
        onChanged={() => {
          setRevision((n) => n + 1);
          refresh();
        }}
      />
      <ItemEditor
        mode={editor}
        vaults={vaults}
        tags={tags}
        places={places}
        onClose={() => {
          setEditor(null);
        }}
        onSaved={(itemId) => {
          setEditor(null);
          openItem(itemId);
          setRevision((n) => n + 1);
          refresh();
        }}
        onUnread={() => {
          setEditor(null);
          notify(t('error.saved-unread'));
          refresh();
        }}
      />
    </div>
  );
}
