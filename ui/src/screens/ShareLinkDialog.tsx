import { useState } from 'react';
import { useBackend } from '../backend/context';
import type { LinksBackend } from '../backend/links-types';
import type { ItemDetail } from '../backend/types';
import { Icon } from '../components/icons';
import { useFailure } from '../components/toast';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { Input, Label } from '../components/ui/input';
import { useI18n } from '../i18n';
import { LifetimeSelect, useLinkCopied } from './LinksView';

/** "Per Link teilen" of an item (spec/08, OI-75), where the backend has links. */
export function ShareLinkButton({ item }: { item: ItemDetail }) {
  const links = useBackend().links;
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  if (links === undefined) {
    return null;
  }
  return (
    <>
      <button
        type="button"
        className="flex items-center gap-2 rounded-[10px] border border-line bg-panel px-3 py-2 hover:bg-side"
        onClick={() => {
          setOpen(true);
        }}
      >
        <Icon name="external" className="text-muted" />
        {t('links.share.open')}
      </button>
      <ShareLinkDialog
        links={links}
        item={item}
        open={open}
        onClose={() => {
          setOpen(false);
        }}
      />
    </>
  );
}

/**
 * Chooses what a share link carries (fields, URLs, notes), its lifetime, views and an optional password. The link
 * goes to the clipboard in the backend; the UI never sees it. A private SSH key needs an extra confirmation.
 */
export function ShareLinkDialog({ links, item, open, onClose }: { links: LinksBackend; item: ItemDetail; open: boolean; onClose: () => void }) {
  const { t } = useI18n();
  const copied = useLinkCopied();
  const fail = useFailure();
  const [fields, setFields] = useState<ReadonlySet<string>>(() => new Set(item.fields.map((f) => f.id)));
  const [urls, setUrls] = useState(item.urls.length > 0);
  const [notes, setNotes] = useState(false);
  const [hours, setHours] = useState(168);
  const [views, setViews] = useState(1);
  const [allowKey, setAllowKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const privateKey = item.fields.some((f) => f.kind === 'ssh-private-key' && fields.has(f.id));
  const nothing = fields.size === 0 && !urls && !notes;
  const toggle = (id: string) => {
    setFields((previous) => {
      const next = new Set(previous);
      if (!next.delete(id)) {
        next.add(id);
      }
      return next;
    });
  };
  const check = (label: string, checked: boolean, onChange: () => void, key: string) => (
    <label key={key} className="flex items-center gap-2 text-sm">
      <input type="checkbox" checked={checked} onChange={onChange} />
      {label}
    </label>
  );
  return (
    <Dialog open={open} onOpenChange={onClose}>
      {open && (
        <DialogContent title={t('links.share.title')} description={t('links.share.description')}>
          <form
            className="flex flex-col gap-3 overflow-y-auto px-[18px] py-3"
            onSubmit={(event) => {
              event.preventDefault();
              const password = (event.currentTarget.elements.namedItem('password') as HTMLInputElement).value;
              setBusy(true);
              links
                .createShareLink(item.id, {
                  fieldIds: item.fields.filter((f) => fields.has(f.id)).map((f) => f.id),
                  urls,
                  notes,
                  title: null,
                  expiresHours: hours,
                  maxViews: views,
                  password: password === '' ? null : password,
                  allowPrivateKey: privateKey && allowKey,
                })
                .then(
                  (created) => {
                    copied(created);
                    onClose();
                  },
                  (error: unknown) => {
                    fail(error);
                  },
                )
                .finally(() => {
                  setBusy(false);
                });
            }}
          >
            <fieldset className="m-0 flex flex-col gap-1 border-0 p-0">
              {item.urls.length > 0 &&
                check(
                  t('links.share.urls'),
                  urls,
                  () => {
                    setUrls(!urls);
                  },
                  'urls',
                )}
              {item.fields.map((f) =>
                check(
                  f.label ?? t(`kind.${f.kind}`),
                  fields.has(f.id),
                  () => {
                    toggle(f.id);
                  },
                  f.id,
                ),
              )}
              {item.notes !== null &&
                check(
                  t('links.share.notes'),
                  notes,
                  () => {
                    setNotes(!notes);
                  },
                  'notes',
                )}
            </fieldset>
            {privateKey &&
              check(
                t('links.share.privateKey'),
                allowKey,
                () => {
                  setAllowKey(!allowKey);
                },
                'key',
              )}
            <LifetimeSelect value={hours} onChange={setHours} />
            <Label className="flex flex-col gap-1">
              {t('links.share.views')}
              <Input
                type="number"
                min={1}
                max={100}
                value={views}
                onChange={(event) => {
                  setViews(Number(event.target.value));
                }}
              />
            </Label>
            <Label className="flex flex-col gap-1">
              {t('links.password')}
              <Input name="password" type="password" autoComplete="off" />
            </Label>
            <div className="flex justify-end gap-2">
              <DialogClose asChild>
                <Button>{t('links.cancel')}</Button>
              </DialogClose>
              <Button type="submit" variant="primary" disabled={busy || nothing || (privateKey && !allowKey)}>
                {t('links.create')}
              </Button>
            </div>
          </form>
        </DialogContent>
      )}
    </Dialog>
  );
}
