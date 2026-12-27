import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { useBackend } from '../backend/context';
import {
  SIGN_IN_KINDS,
  errorCode,
  type AttachmentView,
  type FieldView,
  type ItemDetail,
  type SharingState,
  type TotpCode,
  type VaultSummary,
} from '../backend/types';
import { Avatar, EmptyState, ErrorState, LoadingState } from '../components/common';
import { useConfirm } from '../components/confirm';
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

function Detail({
  item,
  vaults,
  onEdit,
  onChanged,
  onTag,
  onPlace,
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
    backend.moveToTrash(item.id).then(() => {
      notify(t('detail.trashed', { title: item.title }));
      onTrashed();
    }, fail);
  };

  const toggleFavorite = () => {
    backend.setFavorite(item.id, !item.favorite).then(() => {
      onReload();
      onChanged();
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
          <Button
            size="icon"
            aria-pressed={item.favorite}
            aria-label={item.favorite ? t('detail.unfavorite') : t('detail.favorite')}
            onClick={toggleFavorite}
          >
            <Icon name="star" className={cn(item.favorite && 'fill-current text-warn')} />
          </Button>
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
              <Button size="icon" aria-label={t('detail.trash')} onClick={moveToTrash}>
                <Icon name="trash" />
              </Button>
            </>
          )}
        </div>
      </header>

      {supported ? (
        <>
          <Fields item={item} onTag={onTag} onPlace={onPlace} />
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

function Fields({ item, onTag, onPlace }: { item: ItemDetail } & Pick<ItemDetailProps, 'onTag' | 'onPlace'>) {
  const { t, relative } = useI18n();
  const backend = useBackend();
  const fail = useFailure();
  const reveal = useReveal();
  const now = useNow();
  const passkey = item.passkey;

  return (
    <>
      <dl className="m-0 rounded-xl border border-line bg-panel">
        {item.fields.map((field) => (
          <FieldRow key={field.id} itemId={item.id} field={field} revealed={reveal.values.get(field.id)} reveal={reveal} />
        ))}
        {item.totp !== null && <TotpRow itemId={item.id} />}
        {passkey !== null && (
          <Row label={t('detail.passkey')}>
            <dd className="m-0">
              {passkey.lastUsed === null
                ? t('detail.passkeyStored', { rpId: passkey.rpId })
                : t('detail.passkeyUsed', { rpId: passkey.rpId, when: relative(passkey.lastUsed, now) })}
            </dd>
            <dd className="m-0" />
          </Row>
        )}
        {item.signIn.length > 0 && <SignInRow item={item} onPlace={onPlace} />}
        {item.urls.map((url, index) => (
          <Row key={url} label={t('detail.url')}>
            <dd className="m-0 truncate text-accent">{url}</dd>
            <dd className="m-0 flex gap-1.5">
              <Button
                size="sm"
                aria-label={t('detail.openLabel', { url })}
                onClick={() => {
                  backend.openUrl(item.id, index).catch(fail);
                }}
              >
                <Icon name="external" className="size-3" />
                {t('detail.open')}
              </Button>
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

function Attachments({ item, editable, onReload }: { item: ItemDetail; editable: boolean; onReload: () => void }) {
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
              <Button
                size="sm"
                aria-label={t('attachment.saveLabel', { name: file.name })}
                onClick={() => {
                  save(file);
                }}
              >
                {t('attachment.save')}
              </Button>
              {editable && (
                <Button
                  size="sm"
                  variant="danger"
                  aria-label={t('attachment.removeLabel', { name: file.name })}
                  onClick={() => {
                    remove(file);
                  }}
                >
                  {t('attachment.remove')}
                </Button>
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
    <div className="grid grid-cols-[120px_1fr_auto] items-center gap-2.5 border-b border-line px-3.5 py-[11px] last:border-b-0">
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
  const notify = useToast();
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

  const copy = () => {
    backend.copyField(itemId, field.id).then((result) => {
      notify(t('detail.copied', { label, seconds: result.clearsAfterSeconds }));
    }, fail);
  };

  return (
    <Row label={label}>
      <dd className={cn('m-0 min-w-0 break-all whitespace-pre-wrap', mono && 'font-mono text-[13.5px]')}>
        {field.concealed ? <Concealed value={revealed} /> : field.value}
      </dd>
      <dd className="m-0 flex gap-1.5">
        {field.concealed && (
          <Button
            size="sm"
            aria-pressed={shown}
            aria-label={shown ? t('detail.hideLabel', { label }) : t('detail.showLabel', { label })}
            onClick={toggle}
          >
            {shown ? t('detail.hide') : t('detail.show')}
          </Button>
        )}
        <Button size="sm" aria-label={t('detail.copyLabel', { label })} onClick={copy}>
          {t('detail.copy')}
        </Button>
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
  const notify = useToast();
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

  const copy = () => {
    backend.copyTotpCode(itemId).then((result) => {
      notify(t('detail.copied', { label: t('detail.totp'), seconds: result.clearsAfterSeconds }));
    }, fail);
  };

  return (
    <Row label={t('detail.totp')}>
      <dd className="m-0 flex items-center gap-2.5 font-mono text-[13.5px]">
        {code === null ? '––– –––' : <TotpValue code={code} now={now} />}
      </dd>
      <dd className="m-0 flex gap-1.5">
        <Button size="sm" aria-label={t('detail.copyLabel', { label: t('detail.totp') })} onClick={copy}>
          {t('detail.copy')}
        </Button>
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
