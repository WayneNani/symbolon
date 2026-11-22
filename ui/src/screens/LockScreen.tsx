import { useState } from 'react';
import { useAppInfo, useBackend } from '../backend/context';
import { errorCode, type BackendErrorCode } from '../backend/types';
import { Icon } from '../components/icons';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';

/** Shown while locked. Unlocking happens in the backend with the platform method; the UI never sees a key. */
export function LockScreen({ onUnlocked }: { onUnlocked: () => void }) {
  const { t } = useI18n();
  const backend = useBackend();
  const { unlockMethod } = useAppInfo();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);

  const unlock = () => {
    setBusy(true);
    setFailure(null);
    backend.unlock().then(onUnlocked, (error: unknown) => {
      setBusy(false);
      setFailure(errorCode(error));
    });
  };

  return (
    <main className="grid flex-1 place-items-center bg-bg p-4">
      <section
        aria-labelledby="lock-title"
        className="flex w-full max-w-sm flex-col items-center gap-3 rounded-2xl border border-line bg-panel px-6 py-8 text-center shadow-xl"
      >
        <span className="grid size-14 place-items-center rounded-2xl bg-accent-soft text-accent">
          <Icon name="lock" className="size-7" />
        </span>
        <h1 id="lock-title" className="m-0 text-xl font-semibold">
          {t('lock.title')}
        </h1>
        <p className="m-0 text-sm text-muted">{t('lock.hint')}</p>
        {/* autoFocus: the only action on this screen */}
        <Button variant="primary" className="mt-2 w-full py-2.5" autoFocus disabled={busy} onClick={unlock}>
          {busy ? t('lock.unlocking') : t(`lock.unlock.${unlockMethod}`)}
        </Button>
        {failure !== null && (
          <p role="alert" className="m-0 text-sm text-bad">
            {t(`error.${failure}`)}
          </p>
        )}
      </section>
    </main>
  );
}
