import { useCallback, useState } from 'react';
import type { BrowserBackend } from '../backend/browser-types';
import { useBackend } from '../backend/context';
import { EmptyState, ErrorState, LoadingState } from '../components/common';
import { useConfirm } from '../components/confirm';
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
  const { ask, dialog } = useConfirm();
  const [open, setOpen] = useState<string | null>(null);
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
            <li key={extension.id} className="flex flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
              <div className="flex items-center gap-3">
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
                  aria-expanded={open === extension.id}
                  onClick={() => {
                    setOpen((current) => (current === extension.id ? null : extension.id));
                  }}
                >
                  {t('browser.releases.show')}
                </Button>
                <Button
                  onClick={() => {
                    ask({
                      title: t('browser.list.remove.title'),
                      body: t('browser.list.remove.body'),
                      confirm: t('browser.list.remove'),
                      onConfirm: () => {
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
              </div>
              {open === extension.id && <ReleaseLog browser={browser} id={extension.id} />}
            </li>
          ))}
        </ul>
      )}
      {state.status === 'ok' && <Connect browser={browser} first={state.data.length === 0} />}
      {dialog}
    </section>
  );
}

/** How to connect a browser (spec/14 BX-32): open while none is paired. Hidden where the app does not know the command. */
function Connect({ browser, first }: { browser: BrowserBackend; first: boolean }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const load = useCallback(() => browser.getSetup(), [browser]);
  const { state } = useAsync(load);
  if (state.status !== 'ok' || state.data === '') {
    return null;
  }
  return (
    <details open={first} className="rounded-xl border border-line bg-panel px-4 py-3 text-sm">
      <summary className="cursor-pointer font-semibold">{t(first ? 'browser.connect' : 'browser.connect.more')}</summary>
      <ol className="m-0 mt-2 flex list-decimal flex-col gap-2.5 pl-5">
        <li>
          {t('browser.connect.command')}
          <code className="my-1.5 block rounded-lg border border-line bg-page px-3 py-2 font-mono text-xs break-all select-all">
            {state.data}
          </code>
          <Button
            onClick={() => {
              browser.copySetup().then(() => {
                notify(t('browser.connect.copied'));
              }, fail);
            }}
          >
            {t('browser.connect.copy')}
          </Button>
        </li>
        <li>{t('browser.connect.restart')}</li>
        <li>{t('browser.connect.pair')}</li>
      </ol>
    </details>
  );
}

/** The release log of a pairing (spec/14 BX-42): what it received, newest first. */
function ReleaseLog({ browser, id }: { browser: BrowserBackend; id: string }) {
  const { t, locale } = useI18n();
  const load = useCallback(() => browser.listReleases(id), [browser, id]);
  const { state, reload } = useAsync(load);
  const time = new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' });
  return (
    <div className="border-t border-line pt-2">
      <h3 className="m-0 text-sm font-semibold">{t('browser.releases.title')}</h3>
      <p className="m-0 text-xs text-muted">{t('browser.releases.hint')}</p>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && state.data.since !== null && (
        <p role="alert" className="m-0 text-warn">
          {t('browser.releases.since', { date: time.format(new Date(state.data.since)) })}
        </p>
      )}
      {state.status === 'ok' && state.data.releases.length === 0 && <p className="m-0 text-muted">{t('browser.releases.empty')}</p>}
      {state.status === 'ok' && state.data.releases.length > 0 && (
        <ul className="m-0 list-none p-0">
          {state.data.releases.map((r, i) => (
            <li key={i} className="flex flex-wrap gap-x-3 py-0.5">
              <span className="text-muted">{time.format(new Date(r.at))}</span>
              <span className="font-medium">{t(`browser.releases.kind.${r.kind}`)}</span>
              <span>{r.title}</span>
              <span className="font-mono text-xs break-all text-muted">{r.origin}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
