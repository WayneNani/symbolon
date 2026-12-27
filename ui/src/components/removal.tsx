import type { ExposedItem, RemovalPreview } from '../backend/sharing-types';
import { useI18n } from '../i18n';
import { Button } from './ui/button';
import { Dialog, DialogClose, DialogContent } from './ui/dialog';

/** Who lost an access, and the items it gave. */
export interface Removed {
  name: string;
  items: ExposedItem[];
}

/** What a removal accepts beside it (spec/05 RV-9), shown before the user decides. */
export function RemovalWarnings({ preview }: { preview: RemovalPreview }) {
  const { t } = useI18n();
  return (
    <>
      {preview.unknown && <p className="m-0 text-warn">{t('sharing.remove.unknown')}</p>}
      {preview.changes.length > 0 && (
        <>
          <p className="m-0 text-warn">{t('sharing.remove.waiting')}</p>
          <ul className="m-0 list-disc pl-5">
            {preview.changes.map((c, i) => (
              <li key={i}>{t('sharing.remove.change', { seq: c.seq, account: c.account })}</li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}

/** The items a removed account could read, with the line of an SSH key to delete (spec/09 SA-17); vault names where it lay. */
export function ExposedList({ items }: { items: readonly (ExposedItem & { vault?: string })[] }) {
  const { t } = useI18n();
  if (items.length === 0) {
    return null;
  }
  return (
    <ul className="m-0 flex list-disc flex-col gap-1 overflow-y-auto py-3 pr-[18px] pl-9 text-sm">
      {items.map((item, i) => (
        <li key={i}>
          {item.title === '' ? t('sharing.removed.unreadable') : item.title}
          {item.vault !== undefined && <span className="text-xs text-muted"> · {item.vault}</span>}
          {item.type === 'ssh-key' && (
            <span className="block text-xs text-muted">
              {item.line === '' ? t('sharing.removed.ssh.unreadable') : t('sharing.removed.ssh', { type: item.keyType, fingerprint: item.fingerprint })}
            </span>
          )}
          {item.line !== '' && <code className="block break-all text-xs select-all">{item.line}</code>}
        </li>
      ))}
    </ul>
  );
}

/** The items a removed account could read: what it saw stays known (spec/05 §9). */
export function RemovedDialog({ removed, onClose }: { removed: Removed | null; onClose: () => void }) {
  const { t, tp } = useI18n();
  const name = { name: removed?.name ?? '' };
  const count = removed?.items.length ?? 0;
  return (
    <Dialog open={removed !== null} onOpenChange={onClose}>
      {removed !== null && (
        <DialogContent
          title={t('sharing.removed.title', name)}
          description={count === 0 ? t('sharing.removed.none', name) : tp('sharing.removed.body', count, name)}
          className="w-[min(460px,calc(100vw-32px))]"
        >
          <ExposedList items={removed.items} />
          <div className="flex justify-end px-[18px] py-3">
            <DialogClose asChild>
              <Button variant="primary">{t('sharing.removed.close')}</Button>
            </DialogClose>
          </div>
        </DialogContent>
      )}
    </Dialog>
  );
}
