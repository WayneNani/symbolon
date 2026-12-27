import type { ExposedItem, RemovalPreview } from '../backend/sharing-types';
import { useI18n } from '../i18n';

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
