import { Fragment, useState, type ReactNode, type Ref } from 'react';
import { useAppInfo, useBackend } from '../backend/context';
import type { ListScope, Overview, VaultSection } from '../backend/types';
import { VaultDot } from '../components/common';
import { Icon, type IconName } from '../components/icons';
import { Badge, Kbd } from '../components/ui/badge';
import { useI18n } from '../i18n';
import { cn } from '../lib/cn';
import { shortcutLabel } from '../lib/keys';
import type { AsyncState } from '../lib/useAsync';

/** The number of tags shown without a click. */
const TAGS = 6;

const SECTIONS: readonly VaultSection[] = ['personal', 'family', 'team', 'secrets'];

export type View =
  | { kind: 'items'; scope: ListScope }
  | { kind: 'access'; vaultId: string }
  | { kind: 'trash' }
  | { kind: 'security' }
  | { kind: 'ssh' }
  | { kind: 'admin' }
  | { kind: 'agents' }
  | { kind: 'browser' }
  | { kind: 'icons' }
  | { kind: 'links' }
  | { kind: 'import' }
  | { kind: 'contacts' }
  | { kind: 'waiting' }
  | { kind: 'settings' }
  | { kind: 'alerts' };

export interface SidebarProps {
  overview: AsyncState<Overview>;
  view: View;
  searchText: string;
  searchRef: Ref<HTMLInputElement>;
  onSearch: (text: string) => void;
  onView: (view: View) => void;
  onPalette: () => void;
  onLock: () => void;
  /** Creates a vault; left out where the host cannot. */
  onNewVault?: (() => void) | undefined;
  /** Shown below the navigation (the sync state). */
  footer?: ReactNode;
}

function sameView(a: View, b: View): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

export function Sidebar({ overview, view, searchText, searchRef, onSearch, onView, onPalette, onLock, onNewVault, footer }: SidebarProps) {
  const { t, tp } = useI18n();
  const { platform } = useAppInfo();
  const [allTags, setAllTags] = useState(false);
  const data = overview.status === 'ok' ? overview.data : null;
  const tags = data?.tags ?? [];
  const attention = data?.securityAttention ?? 0;
  const alerts = data?.alerts ?? 0;
  const hasSsh = useBackend().ssh !== undefined;
  const hasAdmin = useBackend().admin !== undefined; // org administration (spec/13 §4)
  const hasAgents = useBackend().agents !== undefined; // AI agents (spec/23)
  const hasBrowser = useBackend().browser !== undefined;
  const hasIcons = useBackend().icons !== undefined; // website icons (spec/19)
  const hasLinks = useBackend().links !== undefined; // request and share links (OI-170)
  const hasSettings = useBackend().settings !== undefined; // device-local settings (OI-75)
  const hasImport = useBackend().importer !== undefined; // the import dialog (spec/11 IE-24)
  // Vaults that wait for the acceptance of their owner (spec/05 SH-11).
  const waiting = data?.waiting ?? 0;
  const hasWaiting = useBackend().consent !== undefined && (waiting > 0 || view.kind === 'waiting');
  const waitingLabel = data?.moreWaiting === true ? t('nav.waiting.more', { count: waiting }) : tp('nav.waiting.count', waiting);
  const hasContacts = useBackend().contacts !== undefined; // contacts and safety numbers (spec/13 AV-7a)

  const nav = (target: View, icon: ReactNode, label: string, extra?: ReactNode) => (
    <li>
      <button
        type="button"
        aria-current={sameView(view, target) ? 'page' : undefined}
        onClick={() => {
          onView(target);
        }}
        className={cn(
          'flex w-full items-center gap-[9px] rounded-[7px] px-2 py-1.5 text-left text-ink',
          sameView(view, target) ? 'bg-sel font-semibold' : 'hover:bg-panel',
        )}
      >
        {icon}
        <span className="min-w-0 flex-1 truncate">{label}</span>{' '}
        {extra}
      </button>
    </li>
  );
  const icon = (name: IconName) => <Icon name={name} className="text-muted" />;
  const count = (n: number | undefined) =>
    n === undefined ? undefined : <span className="text-xs text-faint">{n}</span>;

  return (
    <aside className="flex min-h-0 flex-col gap-0.5 overflow-y-auto border-r border-line bg-side px-2.5 py-3">
      <div role="search" className="mb-2.5 flex items-center gap-2 rounded-lg border border-line bg-panel px-2.5 py-1.5 focus-within:outline-2 focus-within:outline-accent">
        <Icon name="search" className="text-faint" />
        <input
          ref={searchRef}
          type="search"
          aria-label={t('search.label')}
          placeholder={t('search.placeholder')}
          value={searchText}
          onChange={(event) => {
            onSearch(event.target.value);
          }}
          className="min-w-0 flex-1 border-0 bg-transparent text-sm text-ink outline-none placeholder:text-faint"
          spellCheck={false}
          autoComplete="off"
        />
        <button type="button" aria-label={t('palette.open')} onClick={onPalette} className="flex">
          <Kbd>{shortcutLabel('K', platform, t)}</Kbd>
        </button>
      </div>
      <nav aria-label={t('nav.label')} className="flex flex-1 flex-col">
        <ul className="m-0 list-none p-0">
          {nav({ kind: 'items', scope: { kind: 'all' } }, icon('all'), t('nav.all'), count(data?.allCount))}
          {nav({ kind: 'items', scope: { kind: 'favorites' } }, icon('star'), t('nav.favorites'), count(data?.favoriteCount))}
          {nav({ kind: 'items', scope: { kind: 'recent' } }, icon('clock'), t('nav.recent'))}
          {nav(
            { kind: 'alerts' },
            <Icon name="alert" className={data?.alarm === true ? 'text-bad' : 'text-muted'} />,
            t('nav.alerts'),
            alerts > 0 && (
              <Badge tone={data?.alarm === true ? 'bad' : 'warn'}>
                <span aria-hidden="true">{alerts}</span>
                <span className="sr-only">{tp('nav.alerts.count', alerts)}</span>
              </Badge>
            ),
          )}
        </ul>
        {SECTIONS.map((section) => {
          const vaults = data?.vaults.filter((vault) => vault.section === section) ?? [];
          if (vaults.length === 0) {
            return null;
          }
          return (
            <div key={section}>
              <h2 id={`section-${section}`} className="mx-2 mt-3 mb-1 text-[11px] font-normal tracking-[.06em] text-faint uppercase">
                {t(`section.${section}`)}
              </h2>
              <ul aria-labelledby={`section-${section}`} className="m-0 list-none p-0">
                {vaults.map((vault) => (
                  <Fragment key={vault.id}>
                    {nav(
                      { kind: 'items', scope: { kind: 'vault', vaultId: vault.id } },
                      section === 'secrets' ? icon('code') : <VaultDot color={vault.color} />,
                      vault.name,
                      count(vault.itemCount),
                    )}
                  </Fragment>
                ))}
              </ul>
            </div>
          );
        })}
        {onNewVault !== undefined && (
          <button
            type="button"
            onClick={onNewVault}
            className="mt-2 flex items-center gap-[9px] rounded-[7px] px-2 py-1.5 text-left text-accent hover:bg-panel"
          >
            <Icon name="plus" />
            {t('vault.new')}
          </button>
        )}
        {tags.length > 0 && (
          <div>
            <h2 id="section-tags" className="mx-2 mt-3 mb-1 text-[11px] font-normal tracking-[.06em] text-faint uppercase">
              {t('nav.tags')}
            </h2>
            <ul aria-labelledby="section-tags" className="m-0 list-none p-0">
              {tags.slice(0, allTags ? tags.length : TAGS).map((tag) => (
                <Fragment key={tag.name}>
                  {nav({ kind: 'items', scope: { kind: 'tag', tag: tag.name } }, <Hash />, tag.name, count(tag.count))}
                </Fragment>
              ))}
            </ul>
            {tags.length > TAGS && (
              <button
                type="button"
                className="px-2 py-1 text-xs text-accent"
                onClick={() => {
                  setAllTags(!allTags);
                }}
              >
                {allTags ? t('nav.tags.less') : t('nav.tags.all', { count: tags.length })}
              </button>
            )}
          </div>
        )}
        {hasWaiting && (
          <ul className="m-0 mt-3 list-none p-0">
            {nav(
              { kind: 'waiting' },
              icon('users'),
              t('nav.waiting'),
              waiting > 0 && (
                <Badge>
                  <span aria-hidden="true">
                    {waiting}
                    {data?.moreWaiting === true && '+'}
                  </span>
                  <span className="sr-only">{waitingLabel}</span>
                </Badge>
              ),
            )}
          </ul>
        )}
        <ul className="m-0 mt-auto list-none border-t border-line p-0 pt-2.5">
          {nav({ kind: 'trash' }, icon('trash'), t('nav.trash'), count(data?.trashCount))}
          {hasLinks && nav({ kind: 'links' }, icon('external'), t('nav.links'))}
          {hasImport && nav({ kind: 'import' }, icon('download'), t('nav.import'))}
          {hasSsh && nav({ kind: 'ssh' }, icon('key'), t('nav.ssh'))}
          {hasAgents && nav({ kind: 'agents' }, icon('code'), t('nav.agents'))}
          {hasContacts && nav({ kind: 'contacts' }, icon('users'), t('nav.contacts'))}
          {hasAdmin && nav({ kind: 'admin' }, icon('users'), t('nav.admin'))}
          {hasBrowser && nav({ kind: 'browser' }, icon('external'), t('nav.browser'))}
          {hasIcons && nav({ kind: 'icons' }, icon('image'), t('nav.icons'))}
          {hasSettings && nav({ kind: 'settings' }, icon('monitor'), t('nav.settings'))}
          {nav(
            { kind: 'security' },
            icon('shield'),
            t('nav.security'),
            attention > 0 && (
              <Badge tone="warn">
                <span aria-hidden="true">{attention}</span>
                <span className="sr-only">{tp('nav.attention', attention)}</span>
              </Badge>
            ),
          )}
          <li>
            <button
              type="button"
              onClick={onLock}
              className="flex w-full items-center gap-[9px] rounded-[7px] px-2 py-1.5 text-left text-ink hover:bg-panel"
            >
              {icon('lock')}
              <span className="flex-1">{t('nav.lock')}</span>{' '}
              <Kbd>{shortcutLabel('L', platform, t)}</Kbd>
            </button>
          </li>
        </ul>
        {footer}
      </nav>
    </aside>
  );
}

function Hash() {
  return (
    <span aria-hidden="true" className="w-4 text-center text-muted">
      #
    </span>
  );
}
