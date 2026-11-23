import { useCallback, useState } from 'react';
import type { BrowserBackend } from '../backend/browser-types';
import { useBackend } from '../backend/context';
import { EmptyState, ErrorState, LoadingState } from '../components/common';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { useI18n, type MessageKey } from '../i18n';
import { useAsync } from '../lib/useAsync';

/** The "Browser-Erweiterung" view of the sidebar, shown where the backend has the extension channel. */
export function BrowserExtensionsSection() {
  const browser = useBackend().browser;
  if (browser === undefined) {
    return null;
  }
  return <BrowserExtensionsView browser={browser} />;
}

/** The paired extensions with their removal (spec/14 BX-13). */
export function BrowserExtensionsView({ browser }: { browser: BrowserBackend }) {
  const { t, locale } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const load = useCallback(() => browser.listExtensions(), [browser]);
  const { state, reload } = useAsync(load);
  const [confirm, setConfirm] = useState<ConfirmRequest | null>(null);
  const date = new Intl.DateTimeFormat(locale, { dateStyle: 'medium' });

  return (
    <section aria-labelledby="browser-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <div>
        <h2 id="browser-heading" className="m-0 text-xl font-semibold">
          {t('browser.list.title')}
        </h2>
        <p className="m-0 text-sm text-muted">{t('browser.list.hint')}</p>
      </div>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && state.data.length === 0 && <EmptyState icon="key" title={t('browser.list.empty')} body="" />}
      {state.status === 'ok' && state.data.length > 0 && (
        <ul className="m-0 flex list-none flex-col gap-2 p-0">
          {state.data.map((extension) => (
            <li key={extension.id} className="flex items-center gap-3 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
              <div className="min-w-0 flex-1">
                <div className="font-medium">
                  {extension.browser === 'chromium' || extension.browser === 'firefox'
                    ? t(`browser.kind.${extension.browser}` as MessageKey)
                    : extension.browser}
                </div>
                <div className="font-mono text-xs break-all text-muted">{extension.caller}</div>
                <div className="text-xs text-muted">{t('browser.list.created', { date: date.format(new Date(extension.created)) })}</div>
              </div>
              <Button
                onClick={() => {
                  setConfirm({
                    title: t('browser.list.remove.title'),
                    body: t('browser.list.remove.body'),
                    confirm: t('browser.list.remove'),
                    onConfirm: () => {
                      setConfirm(null);
                      browser.removeExtension(extension.id).then(() => {
                        notify(t('browser.list.removed'));
                        reload();
                      }, fail);
                    },
                  });
                }}
              >
                {t('browser.list.remove')}
              </Button>
            </li>
          ))}
        </ul>
      )}
      <ConfirmDialog
        request={confirm}
        onCancel={() => {
          setConfirm(null);
        }}
      />
    </section>
  );
}
