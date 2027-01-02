import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { useBackend } from '../backend/context';
import {
  SIGN_IN_KINDS,
  errorCode,
  type AttachmentView,
  type FieldView,
  type ItemDetail,
  type PasskeyView,
  type SharingState,
  type TotpCode,
  type VaultSummary,
} from '../backend/types';
import { Avatar, EmptyState, ErrorState, LoadingState } from '../components/common';
import { useConfirm } from '../components/confirm';
import { CopyButton, IconButton, RevealButton } from '../components/iconbutton';
import { Icon } from '../components/icons';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { useI18n, type I18n } from '../i18n';
import { cn } from '../lib/cn';
import { useAsync } from '../lib/useAsync';
import { useNow } from '../lib/useNow';
import { useReveal } from '../lib/useReveal';
import { HistoryDialog } from './HistoryDialog';
import { ShareLinkButton } from './ShareLinkDialog';
import { SshKeySection } from './SshKeyPanel';
import { AutoTypeSection } from './AutoTypePanel';

export interface ItemDetailProps {
  itemId: string;
  vaults: VaultSummary[];
  onEdit: (item: ItemDetail) => void;
  onChanged: () => void;
  onTag: (tag: string) => void;
  /** Shows every login with a way to sign in at the place. */
  onPlace: (place: string) => void;
  /** Opens the dialog that moves or copies the item to another vault. */
  onTransfer: (item: ItemDetail) => void;
  /** Called after the item was moved to the trash (the item view closes). */
  onTrashed: () => void;
}

/** Loads and shows one item. Mount it with key={itemId}: switching items drops every revealed value. */
export function ItemDetailView({ itemId, ...props }: ItemDetailProps) {
  const backend = useBackend();
  const load = useCallback(() => backend.getItem(itemId), [backend, itemId]);
  const { state, reload } = useAsync(load);
  if (state.status === 'loading') {
    return <LoadingState />;
  }
  if (state.status === 'error') {
    return <ErrorState code={state.code} onRetry={reload} />;
  }
  return <Detail item={state.data} onReload={reload} {...props} />;
}

/**
 * The star, kept in the personal vault (spec 04 IT-17): it turns at once, takes no second click until the changed item is there,
 * and turns back when the change fails. Blocked it stays focusable, so that everybody gets the reason.
 */
function FavoriteButton({ item, writable, onChanged }: { item: ItemDetail; writable: boolean; onChanged: () => void }) {
  const { t } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const fail = useFailure();
  const [sent, setSent] = useState<ItemDetail | null>(null);
  const waits = sent === item;
  const on = item.favorite !== waits;
  const label = on ? t('detail.unfavorite') : t('detail.favorite');

  const toggle = () => {
    if (waits || !writable) {
      return;
    }
    setSent(item);
    backend.setFavorites([item.id], !on).then(onChanged, (error: unknown) => {
      setSent(null);
      if (errorCode(error) === 'invalid') {
        notify(t('detail.favoritesFull'));
      } else {
        fail(error);
      }
    });
  };

  return (
    <Button
      size="icon"
      aria-pressed={on}
      aria-label={label}
      aria-disabled={waits || !writable}
      data-tip={writable ? label : t('detail.favoriteBlocked')}
      {...(!writable && { 'aria-description': t('detail.favoriteBlocked'), className: 'cursor-not-allowed opacity-50' })}
      onClick={toggle}
    >
      <Icon name="star" className={cn(on && 'fill-current text-warn')} />
    </Button>
  );
}

function Detail({
  item,
  vaults,
  onEdit,
  onChanged,
  onTag,
  onPlace,
  onTransfer,
  onTrashed,
  onReload,
}: Omit<ItemDetailProps, 'itemId'> & { item: ItemDetail; onReload: () => void }) {
  const { t, tp, relative } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const fail = useFailure();
  const now = useNow();
  const [historyOpen, setHistoryOpen] = useState(false);
  const supported = item.type !== null;
  const vault = vaults.find((candidate) => candidate.id === item.vaultId);
  // Items of unknown types are never written: the client could not keep what it does not understand (IT-9).
  const editable = supported && vault?.writable === true;

  const moveToTrash = () => {
    backend.trashItems([item.id]).then(() => {
      notify(t('detail.trashed', { title: item.title }));
      onTrashed();
    }, fail);
  };

  return (
    <article aria-labelledby="item-title" className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto px-[26px] py-[22px]">
      <header className="flex items-center gap-3.5">
        <Avatar title={item.title} size="lg" />
        <div className="min-w-0">
          <h2 id="item-title" className="m-0 truncate text-xl font-semibold">
            {item.title}
          </h2>
          <p className="m-0 text-muted">{vault?.name}</p>
        </div>
        <div className="ml-auto flex gap-1.5">
          <FavoriteButton
            item={item}
            writable={vaults.some((own) => own.section === 'personal' && own.writable)}
            onChanged={() => {
              onReload();
              onChanged();
            }}
          />
          {supported && (
            <Button
              size="icon"
              aria-label={t('transfer.open')}
              data-tip={t('transfer.open')}
              onClick={() => {
                onTransfer(item);
              }}
            >
              <Icon name="move" />
            </Button>
          )}
          {editable && (
            <>
              <Button
                onClick={() => {
                  onEdit(item);
                }}
              >
                <Icon name="edit" />
                {t('detail.edit')}
              </Button>
              <Button size="icon" aria-label={t('detail.trash')} data-tip={t('detail.trash')} onClick={moveToTrash}>
                <Icon name="trash" />
              </Button>
            </>
          )}
        </div>
      </header>

      {supported ? (
        <>
          <Fields
            item={item}
            editable={editable}
            onReload={() => {
              onReload();
              onChanged();
            }}
            onTag={onTag}
            onPlace={onPlace}
          />
          {item.type === 'ssh-key' && <SshKeySection itemId={item.id} />}
          {item.type === 'login' && <AutoTypeSection itemId={item.id} />}
          <Attachments item={item} editable={editable} onReload={onReload} />
        </>
      ) : (
        <EmptyState icon="alert" title={t('detail.unsupported.title')} body={t('detail.unsupported.body')} />
      )}

      <div className="flex flex-wrap gap-2.5">
        <Pill icon="users">{sharingText(item.sharing, t, tp)}</Pill>
        {supported ? (
          <button
            type="button"
            className="flex items-center gap-2 rounded-[10px] border border-line bg-panel px-3 py-2 hover:bg-side"
            onClick={() => {
              setHistoryOpen(true);
            }}
          >
            <Icon name="history" className="text-muted" />
            {tp('detail.versions', item.versions)}
          </button>
        ) : (
          <Pill icon="history">{tp('detail.versions', item.versions)}</Pill>
        )}
        {supported && <ShareLinkButton item={item} />}
      </div>
      {supported && (
        <HistoryDialog
          item={item}
          open={historyOpen}
          onOpenChange={setHistoryOpen}
          writable={editable}
          onRestored={() => {
            setHistoryOpen(false);
            onReload();
            onChanged();
          }}
        />
      )}

      <footer className="mt-auto flex flex-wrap items-center gap-2 border-t border-line pt-2.5 text-[12.5px] text-ok">
        <Icon name="shieldCheck" />
        {t('detail.verified')}
        <span className="text-muted">
          ·{' '}
          {item.lastModified.at === null
            ? t('detail.modifiedBy', { by: item.lastModified.by })
            : t('detail.modified', {
                by: item.lastModified.by,
                device: item.lastModified.device,
                when: relative(item.lastModified.at, now),
              })}
        </span>
      </footer>
    </article>
  );
}

function sharingText(sharing: SharingState, t: I18n['t'], tp: I18n['tp']): string {
  switch (sharing.kind) {
    case 'private':
      return t('detail.sharing.private');
    case 'vault':
      return tp('detail.sharing.vault', sharing.members);
    case 'group':
      return tp('detail.sharing.group', sharing.members, { name: sharing.name });
    case 'people':
      return tp('detail.sharing.people', sharing.people);
  }
}

function Pill({ icon, children }: { icon: 'users' | 'history'; children: ReactNode }) {
  return (
    <span className="flex items-center gap-2 rounded-[10px] border border-line bg-panel px-3 py-2">
      <Icon name={icon} className="text-muted" />
      {children}
    </span>
  );
}

interface Editable {
  item: ItemDetail;
  editable: boolean;
  onReload: () => void;
}

function Fields({ item, editable, onReload, onTag, onPlace }: Editable & Pick<ItemDetailProps, 'onTag' | 'onPlace'>) {
  const { t } = useI18n();
  const backend = useBackend();
  const fail = useFailure();
  const reveal = useReveal();

  return (
    <>
      <dl className="m-0 rounded-xl border border-line bg-panel">
        {item.fields.map((field) => (
          <FieldRow key={field.id} itemId={item.id} field={field} revealed={reveal.values.get(field.id)} reveal={reveal} />
        ))}
        {item.totp !== null && <TotpRow itemId={item.id} />}
        {item.passkey !== null && (
          <PasskeyRow passkey={item.passkey} item={item} editable={editable} onReload={onReload} />
        )}
        {item.signIn.length > 0 && <SignInRow item={item} onPlace={onPlace} />}
        {item.urls.map((url, index) => (
          <Row key={url} label={t('detail.url')}>
            <dd className="m-0 truncate text-accent">{url}</dd>
            <dd className="m-0 flex gap-0.5">
              <IconButton
                icon="external"
                label={t('detail.openLabel', { url })}
                onClick={() => {
                  backend.openUrl(item.id, index).catch(fail);
                }}
              />
            </dd>
          </Row>
        ))}
        {item.notes !== null && (
          <Row label={t('detail.notes')}>
            <dd className="col-span-2 m-0 whitespace-pre-wrap">{item.notes}</dd>
          </Row>
        )}
        {item.tags.length > 0 && (
          <Row label={t('detail.tags')}>
            <dd className="col-span-2 m-0 flex flex-wrap gap-1">
              {item.tags.map((tag) => (
                <button
                  key={tag}
                  type="button"
                  aria-label={t('detail.tagLabel', { tag })}
                  onClick={() => {
                    onTag(tag);
                  }}
                >
                  <Badge>{tag}</Badge>
                </button>
              ))}
            </dd>
          </Row>
        )}
      </dl>
    </>
  );
}

/** The passkey for a website (spec/29): whose it is, never its key. */
function PasskeyRow({ passkey, item, editable, onReload }: Editable & { passkey: PasskeyView }) {
  const { t } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const fail = useFailure();
  const { ask, dialog } = useConfirm();
  const { rpId, userName } = passkey;

  const remove = () => {
    ask({
      title: t('detail.passkeyConfirm.title'),
      body: t('detail.passkeyConfirm.body', { rpId }),
      details: <p className="m-0">{t('detail.passkeyConfirm.undo')}</p>,
      confirm: t('detail.passkeyConfirm.remove'),
      onConfirm: () => {
        backend.removePasskey(item.id).then(() => {
          notify(t('detail.passkeyRemoved', { rpId }));
          onReload();
        }, fail);
      },
    });
  };

  return (
    <Row label={t('detail.passkey')}>
      <dd className="m-0 min-w-0">
        <span className="block truncate">{rpId}</span>{' '}
        <span className="block truncate text-[12.5px] text-muted">
          {userName === null ? t('detail.passkeyStored') : t('detail.passkeyAccount', { account: userName })}
        </span>
      </dd>
      <dd className="m-0">
        {editable && (
          <Button size="sm" onClick={remove}>
            {t('detail.passkeyRemove')}
          </Button>
        )}
        {dialog}
      </dd>
    </Row>
  );
}

/** The ways to sign in (spec/04 IT-16): those in the item, then the documented ones, each kind once with its places. */
function SignInRow({ item, onPlace }: { item: ItemDetail } & Pick<ItemDetailProps, 'onPlace'>) {
  const { t } = useI18n();
  const kinds = SIGN_IN_KINDS.filter((kind) => item.signIn.some((way) => way.kind === kind));
  return (
    <Row label={t('signin.title')}>
      <dd className="col-span-2 m-0">
        <ul className="m-0 grid list-none gap-1 p-0">
          {(['totp', 'passkey'] as const).map(
            (own) =>
              item[own] !== null && (
                <li key={`own-${own}`}>
                  {t(`signin.own.${own}`)} <span className="text-muted">{t('signin.own')}</span>
                </li>
              ),
          )}
          {kinds.map((kind) => (
            <li key={kind} className="flex flex-wrap items-center gap-1.5">
              {t(`signin.kind.${kind}`)}
              {item.signIn
                .filter((way) => way.kind === kind && way.where !== '')
                .map(({ where }) => (
                  <button
                    key={where}
                    type="button"
                    aria-label={t('signin.placeLabel', { place: where })}
                    onClick={() => {
                      onPlace(where);
                    }}
                  >
                    <Badge tone="accent">{where}</Badge>
                  </button>
                ))}
              {(kind === 'phone' || kind === 'email') && <Badge tone="warn">{t('signin.weak')}</Badge>}
            </li>
          ))}
        </ul>
      </dd>
    </Row>
  );
}

function Attachments({ item, editable, onReload }: Editable) {
  const { t, size } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const fail = useFailure();
  const { ask, dialog } = useConfirm();
  // TOTP items carry only the TOTP configuration (spec 04 §1.1); every other known type can have files.
  const canAdd = editable && item.type !== 'totp';
  if (item.attachments.length === 0 && !canAdd) {
    return null;
  }

  const add = () => {
    backend.addAttachment(item.id).then((file) => {
      if (file !== null) {
        notify(t('attachment.added', { name: file.name }));
        onReload();
      }
    }, fail);
  };

  const save = (file: AttachmentView) => {
    backend.saveAttachment(item.id, file.id).then(
      (saved) => {
        if (saved) {
          notify(t('attachment.saved', { name: file.name }));
        }
      },
      (error: unknown) => {
        notify(t('attachment.saveFailed', { name: file.name, reason: t(`error.${errorCode(error)}`) }));
      },
    );
  };

  const remove = (file: AttachmentView) => {
    ask({
      title: t('attachment.confirmTitle', { name: file.name }),
      body: t('attachment.confirmBody'),
      confirm: t('attachment.remove'),
      onConfirm: () => {
        backend.removeAttachment(item.id, file.id).then(() => {
          notify(t('attachment.removed', { name: file.name }));
          onReload();
        }, fail);
      },
    });
  };

  return (
    <section aria-labelledby="attachments-heading" className="rounded-xl border border-line bg-panel px-3.5 py-3">
      <div className="mb-1 flex items-center gap-2">
        <h3 id="attachments-heading" className="m-0 text-[12.5px] font-normal text-muted">
          {t('attachment.title')}
        </h3>
        {canAdd && (
          <Button size="sm" className="ml-auto" onClick={add}>
            <Icon name="plus" className="size-3" />
            {t('attachment.add')}
          </Button>
        )}
      </div>
      {item.attachments.length === 0 ? (
        <p className="m-0 text-sm text-muted">{t('attachment.empty')}</p>
      ) : (
        <ul className="m-0 list-none p-0">
          {item.attachments.map((file) => (
            <li key={file.id} className="flex items-center gap-2.5 border-b border-line py-2 last:border-b-0">
              <span className="min-w-0 flex-1">
                <span className="block truncate">{file.name}</span>{' '}
                <span className="block text-[12.5px] text-muted">
                  {t('attachment.meta', { mediaType: file.mediaType, size: size(file.size) })}
                </span>
              </span>
              <IconButton
                icon="download"
                label={t('attachment.saveLabel', { name: file.name })}
                onClick={() => {
                  save(file);
                }}
              />
              {editable && (
                <IconButton
                  icon="trash"
                  tone="bad"
                  label={t('attachment.removeLabel', { name: file.name })}
                  onClick={() => {
                    remove(file);
                  }}
                />
              )}
            </li>
          ))}
        </ul>
      )}
      {dialog}
    </section>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[120px_1fr_auto] items-center gap-2.5 border-b border-line min-h-[49px] py-2 pr-2.5 pl-3.5 last:border-b-0">
      <dt className="text-[12.5px] text-muted">{label}</dt>
      {children}
    </div>
  );
}

const monoKinds = new Set(['ssh-public-key', 'card-expiry']);

function FieldRow({
  itemId,
  field,
  revealed,
  reveal,
}: {
  itemId: string;
  field: FieldView;
  revealed: string | undefined;
  reveal: ReturnType<typeof useReveal<string>>;
}) {
  const { t } = useI18n();
  const backend = useBackend();
  const fail = useFailure();
  const label = field.label ?? t(`kind.${field.kind}`);
  const shown = revealed !== undefined;
  const mono = field.concealed || monoKinds.has(field.kind);

  const toggle = () => {
    if (shown) {
      reveal.hide(field.id);
      return;
    }
    backend.revealField(itemId, field.id).then((value) => {
      reveal.show(field.id, value);
    }, fail);
  };

  return (
    <Row label={label}>
      <dd className={cn('m-0 min-w-0 break-all whitespace-pre-wrap', mono && 'font-mono text-[13.5px]')}>
        {field.concealed ? <Concealed value={revealed} /> : field.value}
      </dd>
      <dd className="m-0 flex gap-0.5">
        {field.concealed && (
          <RevealButton name={label} shown={shown} onClick={toggle} />
        )}
        <CopyButton name={label} copy={() => backend.copyField(itemId, field.id)} />
      </dd>
    </Row>
  );
}

/** The value as a text node only while revealed; otherwise a fixed-length mask that does not leak the length. */
function Concealed({ value }: { value: string | undefined }) {
  const { t } = useI18n();
  if (value !== undefined) {
    return <>{value}</>;
  }
  return (
    <>
      <span aria-hidden="true">••••••••••••</span>
      <span className="sr-only">{t('detail.concealed')}</span>
    </>
  );
}

function TotpRow({ itemId }: { itemId: string }) {
  const { t } = useI18n();
  const backend = useBackend();
  const fail = useFailure();
  const [code, setCode] = useState<TotpCode | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const expired = code === null || now >= code.validUntil;

  useEffect(() => {
    const timer = setInterval(() => {
      setNow(Date.now());
    }, 1000);
    return () => {
      clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (!expired) {
      return undefined;
    }
    let active = true;
    backend.getTotpCode(itemId).then(
      (next) => {
        if (active) {
          setCode(next);
          setNow(Date.now());
        }
      },
      (error: unknown) => {
        if (active) {
          fail(error);
        }
      },
    );
    return () => {
      active = false;
    };
  }, [backend, itemId, expired, fail]);

  return (
    <Row label={t('detail.totp')}>
      <dd className="m-0 flex items-center gap-2.5 font-mono text-[13.5px]">
        {code === null ? '––– –––' : <TotpValue code={code} now={now} />}
      </dd>
      <dd className="m-0 flex gap-0.5">
        <CopyButton name={t('detail.totp')} copy={() => backend.copyTotpCode(itemId)} />
      </dd>
    </Row>
  );
}

const RING = 2 * Math.PI * 7;

function TotpValue({ code, now }: { code: TotpCode; now: number }) {
  const { t } = useI18n();
  const seconds = Math.max(0, Math.ceil((code.validUntil - now) / 1000));
  const half = Math.ceil(code.code.length / 2);
  return (
    <>
      {`${code.code.slice(0, half)} ${code.code.slice(half)}`}
      <svg viewBox="0 0 18 18" className="size-[18px] -rotate-90" aria-hidden="true" focusable="false">
        <circle cx="9" cy="9" r="7" fill="none" className="stroke-line" strokeWidth="3" />
        <circle
          cx="9"
          cy="9"
          r="7"
          fill="none"
          className="stroke-accent"
          strokeWidth="3"
          strokeDasharray={`${(RING * seconds) / code.period} ${RING}`}
        />
      </svg>
      <span className="font-sans text-xs text-faint" aria-hidden="true">
        {t('detail.totpRemaining', { seconds })}
      </span>
      <span className="sr-only">{t('detail.totpRemainingLabel', { seconds })}</span>
    </>
  );
}
