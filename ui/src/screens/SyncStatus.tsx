import { useCallback, useEffect, useState } from 'react';
import { useBackend } from '../backend/context';
import { Icon } from '../components/icons';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { useNow } from '../lib/useNow';

/** The sync state in the sidebar: last sync, offline or failed, local copy, unconfirmed device, and "sync now". */
export function SyncStatusLine({ onSynced }: { onSynced: () => void }) {
  const { t, tp, relative } = useI18n();
  const backend = useBackend();
  const now = useNow();
  const load = useCallback(() => backend.getSyncStatus(), [backend]);
  const { state, reload } = useAsync(load);
  const [busy, setBusy] = useState(false);

  useEffect(
    () =>
      backend.onSynced(() => {
        reload();
        onSynced();
      }),
    [backend, reload, onSynced],
  );

  const sync = () => {
    setBusy(true);
    backend.syncNow().then(
      () => {
        setBusy(false);
        reload();
        onSynced();
      },
      () => {
        setBusy(false);
        reload();
      },
    );
  };

  if (state.status !== 'ok') {
    return null;
  }
  const status = state.data;
  const running = busy || status.state === 'syncing';
  const lines: string[] = [];
  if (status.state === 'ok') {
    lines.push(status.lastSync === null ? t('sync.never') : t('sync.ok', { when: relative(status.lastSync, now) }));
  } else if (status.state !== 'syncing') {
    lines.push(t(`sync.${status.state}`));
  }
  if (status.localCopy) {
    lines.push(t('sync.localCopy'));
  }
  if (status.device === 'unconfirmed') {
    lines.push(t('sync.unconfirmed'));
  }
  if (status.failedVaults.length > 0) {
    lines.push(tp('sync.failedVaults', status.failedVaults.length));
  }
  if (status.maintenancePending) {
    lines.push(t('sync.maintenance'));
  }
  return (
    <div role="status" className="mt-2 flex flex-col gap-1 px-2 text-xs text-muted">
      {lines.map((line) => (
        <span key={line} className={status.state === 'ok' ? undefined : 'text-warn'}>
          {line}
        </span>
      ))}
      <button
        type="button"
        disabled={running}
        onClick={sync}
        className="flex items-center gap-1.5 self-start rounded px-1 py-0.5 text-ink hover:bg-panel disabled:opacity-50"
      >
        <Icon name="clock" className="text-muted" />
        {running ? t('sync.running') : t('sync.now')}
      </button>
    </div>
  );
}
