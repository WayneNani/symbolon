import { useCallback, useId, useState, type ReactNode } from 'react';
import { useBackend } from '../backend/context';
import type { SecurityKeyBackend } from '../backend/securitykey-types';
import type { ItemSummary, KeyPasskeys, SignInKind, SignInPlace, VaultSummary } from '../backend/types';
import { ErrorState } from '../components/common';
import { FormDialog } from '../components/formdialog';
import { useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Label, Select } from '../components/ui/input';
import { useI18n } from '../i18n';
import { samePlace } from '../lib/suggest';
import { useAsync } from '../lib/useAsync';
import { PlaceField } from './SignInFields';

export interface SignInPlacesProps {
  /** The place to show open, chosen in an item. */
  place: string | null;
  onOpenItem: (itemId: string) => void;
  /** Called after ways changed (the hints of the report change). */
  onChanged: () => void;
}

/** Where the ways to sign in are, with the logins that depend on each place (spec/04 IT-16), and reading a security key. */
export function SignInPlaces({ place, onOpenItem, onChanged }: SignInPlacesProps) {
  const { t, tp } = useI18n();
  const backend = useBackend();
  const load = useCallback(() => backend.getSignInPlaces(), [backend]);
  const { state, reload } = useAsync(load);
  const { securityKey } = backend;
  const [reading, setReading] = useState(false);
  const places: SignInPlace[] = state.status === 'ok' ? state.data : [];
  return (
    <>
      <div className="flex items-start gap-3">
        <p className="m-0 mb-2 min-w-0 flex-1 text-[13px] text-muted">{t('places.body')}</p>
        {securityKey !== undefined && (
          <Button
            size="sm"
            onClick={() => {
              setReading(true);
            }}
          >
            {t('readkey.open')}
          </Button>
        )}
      </div>
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && places.length === 0 && <p className="m-0 text-sm text-muted">{t('places.empty')}</p>}
      {places.map(({ name, items }) => {
        const open = place !== null && samePlace(name, place);
        const only = items.filter((item) => item.only).length;
        return (
          <details key={name} ref={open ? show : undefined} open={open} className="border-b border-line py-2 last:border-b-0">
            <summary className="cursor-pointer">
              <b>{name}</b> <span className="text-[12.5px] text-muted">{tp('places.count', items.length)}</span>{' '}
              {only > 0 && <Badge tone="warn">{tp('places.only', only)}</Badge>}
            </summary>
            <ul className="m-0 list-none py-1 pl-4">
              {items.map((item) => (
                <li key={item.itemId} className="flex items-center gap-2.5 py-1">
                  <div className="min-w-0 flex-1">
                    <span className="block truncate">{item.title}</span>
                    <span className="text-[12.5px] text-muted">{item.kinds.map((kind) => t(`signin.kind.${kind}`)).join(' · ')}</span>
                  </div>
                  {item.only && <Badge tone="warn">{t('places.onlyWay')}</Badge>}
                  <Button
                    size="sm"
                    aria-label={t('security.findingOpen', { title: item.title })}
                    onClick={() => {
                      onOpenItem(item.itemId);
                    }}
                  >
                    {t('detail.open')}
                  </Button>
                </li>
              ))}
            </ul>
          </details>
        );
      })}
      {securityKey !== undefined && reading && (
        <ReadKey
          securityKey={securityKey}
          keys={places.filter(({ items }) => items.some(({ kinds }) => kinds.some(onKey))).map(({ name }) => name)}
          onClose={() => {
            setReading(false);
          }}
          onSaved={() => {
            setReading(false);
            reload();
            onChanged();
          }}
        />
      )}
    </>
  );
}

/** Whether a way of this kind is on a security key. */
function onKey(kind: SignInKind): boolean {
  return kind === 'security-key' || kind === 'passkey';
}

/** The card is far down the page: what an item led to comes into view. */
function show(element: HTMLElement | null) {
  element?.scrollIntoView({ block: 'center' });
}

interface ReadKeyProps {
  securityKey: SecurityKeyBackend;
  /** The names of the keys that logins name. */
  keys: readonly string[];
  onClose: () => void;
  /** Closes the dialog after a key was read: items may have changed, also when a later one failed. */
  onSaved: () => void;
}

/** What was read of a key: its name, its passkeys and every login that can be changed, for the passkeys that match none. */
interface Read extends KeyPasskeys {
  name: string;
  logins: ItemSummary[];
  vaults: VaultSummary[];
}

function ReadKey({ securityKey, keys, onClose, onSaved }: ReadKeyProps) {
  const { t } = useI18n();
  const backend = useBackend();
  const id = useId();
  const [name, setName] = useState('');
  const [typing, setTyping] = useState(false);
  const [read, setRead] = useState<Read | null>(null);
  if (read !== null) {
    return <ReadResult read={read} securityKey={securityKey} onClose={onSaved} />;
  }
  return (
    <FormDialog
      title={t('readkey.title')}
      description={t('readkey.body')}
      submit={t('readkey.submit')}
      waiting={t('readkey.reading')}
      ready={name.trim() !== ''}
      explain={(code) => (code === 'security-key-unsuitable' ? t('readkey.unsuitable') : null)}
      send={async (pin) => {
        const result = await securityKey.readKeyPasskeys(pin, name.trim());
        const [{ vaults }, all] = await Promise.all([
          backend.getOverview(),
          backend.listItems({ scope: { kind: 'all' }, text: '', filter: 'login' }),
        ]);
        const logins = all.filter((login) => vaults.some((vault) => vault.id === login.vaultId && vault.writable));
        setRead({ ...result, name: name.trim(), logins, vaults });
      }}
      onClose={onClose}
    >
      <div className="grid gap-1">
        <Label htmlFor={id}>{t('readkey.name')}</Label>
        <PlaceField
          id={id}
          places={keys}
          value={name}
          none={t('readkey.name.choose')}
          fresh={t('readkey.name.new')}
          typing={typing}
          onTyping={setTyping}
          onChange={setName}
        />
      </div>
      <p className="m-0 text-xs text-muted">{t('readkey.limits')}</p>
    </FormDialog>
  );
}

/** What was found, and what of it the user wants to have in the items. */
function ReadResult({ read, securityKey, onClose }: { read: Read } & Pick<ReadKeyProps, 'securityKey' | 'onClose'>) {
  const { t, tp } = useI18n();
  const notify = useToast();
  const [chosen, setChosen] = useState(() => read.passkeys.map((passkey) => (passkey.known ? '' : passkey.itemId)));
  const [removed, setRemoved] = useState<ReadonlySet<string>>(() => new Set());
  const choose = (index: number, itemId: string) => {
    setChosen(chosen.map((other, i) => (i === index ? itemId : other)));
  };
  const rows = read.passkeys.map((passkey, index) => ({ ...passkey, index, name: [passkey.rpId, passkey.user].filter(Boolean).join(' · ') }));
  const matched = rows.filter((row) => row.itemId !== '' && !row.known);
  const unsure = rows.filter((row) => row.itemId === '');
  const known = rows.length - matched.length - unsure.length;
  const added = new Set(chosen.filter((itemId) => itemId !== ''));
  const changes = new Set([...added, ...removed]).size;
  return (
    <FormDialog
      title={tp('readkey.result', rows.length, { name: read.name })}
      description={rows.length === 0 ? t('readkey.result.none') : t('readkey.result.body')}
      submit={tp('readkey.save', changes)}
      cancel={t('readkey.close')}
      ready={changes > 0}
      send={async () => {
        // One item after the other: what is saved stays saved when a later one fails, and trying again changes it no more.
        for (const itemId of added) {
          await securityKey.setKeyPasskey(itemId, read.name, true);
        }
        for (const itemId of removed) {
          await securityKey.setKeyPasskey(itemId, read.name, false);
        }
        notify(tp('readkey.saved', changes));
        onClose();
      }}
      onClose={onClose}
    >
      {matched.length > 0 && (
        <Group title={t('readkey.matched')}>
          {matched.map((row) => (
            <li key={row.index}>
              <label className="flex items-center gap-2 py-1">
                <input
                  type="checkbox"
                  checked={chosen[row.index] !== ''}
                  onChange={(event) => {
                    choose(row.index, event.target.checked ? row.itemId : '');
                  }}
                />
                <span className="min-w-0 flex-1 break-words">
                  {row.name} → <b>{row.items.find((item) => item.id === row.itemId)?.title}</b>
                </span>
              </label>
            </li>
          ))}
        </Group>
      )}
      {unsure.length > 0 && (
        <Group title={t('readkey.unsure')}>
          {unsure.map((row) => (
            <li key={row.index} className="grid gap-1 py-1">
              <span className="break-words">{row.name}</span>
              <Select
                aria-label={t('readkey.choose', { passkey: row.name })}
                value={chosen[row.index]}
                onChange={(event) => {
                  choose(row.index, event.target.value);
                }}
              >
                <option value="">{t('readkey.choose.none')}</option>
                <Logins label={t('readkey.choose.site')} items={row.items} />
                <Logins
                  label={t('readkey.choose.others')}
                  items={read.logins.filter((login) => !row.items.some((item) => item.id === login.id))}
                />
              </Select>
            </li>
          ))}
        </Group>
      )}
      {read.missing.length > 0 && (
        <Group title={t('readkey.missing')}>
          {read.missing.map((item) => (
            <li key={item.id} className="flex flex-wrap items-center gap-x-2">
              <label className="flex items-center gap-2 py-1">
                <input
                  type="checkbox"
                  checked={removed.has(item.id)}
                  onChange={(event) => {
                    const next = new Set(removed);
                    if (event.target.checked) {
                      next.add(item.id);
                    } else {
                      next.delete(item.id);
                    }
                    setRemoved(next);
                  }}
                />
                {t('readkey.missing.remove', { title: item.title })}
              </label>
              <span className="text-xs text-muted">{read.vaults.find((vault) => vault.id === item.vaultId)?.name}</span>
            </li>
          ))}
        </Group>
      )}
      {known > 0 && <p className="m-0 text-xs text-muted">{tp('readkey.known', known)}</p>}
    </FormDialog>
  );
}

function Group({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="m-0 text-[13px] font-semibold text-muted">{title}</h3>
      <ul className="m-0 list-none p-0">{children}</ul>
    </section>
  );
}

function Logins({ label, items }: { label: string; items: ItemSummary[] }) {
  return items.length === 0 ? null : (
    <optgroup label={label}>
      {items.map((item) => (
        <option key={item.id} value={item.id}>
          {[item.title, item.subtitle].filter(Boolean).join(' · ')}
        </option>
      ))}
    </optgroup>
  );
}
