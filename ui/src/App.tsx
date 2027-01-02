import { Component, useCallback, useEffect, useState, type ReactNode } from 'react';
import { BackendProvider } from './backend/context';
import type { BackendErrorCode, LockState, VaultBackend } from './backend/types';
import { ErrorState, LoadingState } from './components/common';
import { ToastProvider } from './components/toast';
import { Button } from './components/ui/button';
import { de, I18nProvider, useI18n, type Messages } from './i18n';
import { RestartContext } from './lib/restart';
import { useAsync } from './lib/useAsync';
import { BrokenChainMount } from './screens/BrokenChainDialog';
import { LockScreen } from './screens/LockScreen';
import { MainView } from './screens/MainView';
import { SetupScreen } from './screens/SetupScreen';

export interface AppProps {
  backend: VaultBackend;
  messages?: Messages;
}

/** Entry point for every host (desktop app, extension, preview): pass the host's VaultBackend. */
export function App({ backend, messages = de }: AppProps) {
  return (
    <I18nProvider messages={messages}>
      <ErrorBoundary>
        <Root backend={backend} />
      </ErrorBoundary>
    </I18nProvider>
  );
}

function Root({ backend }: { backend: VaultBackend }) {
  const { t } = useI18n();
  const load = useCallback(
    () => Promise.all([backend.getAppInfo(), backend.getLockState(), backend.getSetup()]),
    [backend],
  );
  const { state, reload } = useAsync(load);
  const [lockEvent, setLockEvent] = useState<LockState | null>(null);
  /** Why the first sync after the last unlock locked the app again. */
  const [refused, setRefused] = useState<BackendErrorCode | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  /** A lock broke a move or a copy off. Here, because the main view and what it knew of the items are gone then. */
  const [interrupted, setInterrupted] = useState<'move' | 'copy' | null>(null);
  const restart = useCallback(
    (text?: string) => {
      setNotice(text ?? null);
      reload();
    },
    [reload],
  );

  // Lock changes from the backend (auto-lock, lock from the tray or another window) win over the initial state.
  useEffect(
    () =>
      backend.onLockChange((state) => {
        setLockEvent(state);
        if (state === 'unlocked') {
          setRefused(null);
        }
      }),
    [backend],
  );
  useEffect(() => backend.onSynced(setRefused), [backend]);

  if (state.status === 'loading') {
    return (
      <main className="flex h-full">
        <LoadingState />
      </main>
    );
  }
  if (state.status === 'error') {
    return (
      <main className="flex h-full">
        <ErrorState code={state.code} onRetry={reload} />
      </main>
    );
  }
  const [info, initialLock, setup] = state.data;
  const locked = (lockEvent ?? initialLock) === 'locked';
  const account = setup.accounts.find((a) => a.current)?.id;
  return (
    <BackendProvider backend={backend} info={info}>
      <RestartContext value={restart}>
        <ToastProvider>
          <div className="flex h-full flex-col">
            {info.preview && (
              <header className="bg-warn-soft px-4 py-1 text-center text-xs text-warn">{t('app.preview')}</header>
            )}
            {interrupted !== null && (
              <div role="alert" className="flex items-center gap-2.5 bg-warn-soft px-4 py-2 text-[13px] text-warn">
                <p className="m-0 min-w-0 flex-1">{t(`transfer.${interrupted}.interrupted`)}</p>
                <Button
                  size="sm"
                  onClick={() => {
                    setInterrupted(null);
                  }}
                >
                  {t('transfer.close')}
                </Button>
              </div>
            )}
            {setup.kind !== 'ready' ? (
              <>
                {notice !== null && (
                  <p role="status" className="m-0 bg-warn-soft px-4 py-2 text-center text-[13px] text-warn">
                    {notice}
                  </p>
                )}
                <SetupScreen initial={setup} onPaired={reload} />
              </>
            ) : locked ? (
              <LockScreen
                key={account}
                byPin={setup.keyStore === 'tpm2'}
                refused={refused}
                onUnlocked={() => {
                  setLockEvent('unlocked');
                }}
              />
            ) : (
              <MainView onInterrupted={setInterrupted} />
            )}
            {/* Also while locked: an unlock completes a recovery and may have to ask before it is done. */}
            <BrokenChainMount />
          </div>
        </ToastProvider>
      </RestartContext>
    </BackendProvider>
  );
}

interface BoundaryState {
  failed: boolean;
}

/** Last line of defence: a render error shows a neutral message (never the error text) instead of a blank window. */
export class ErrorBoundary extends Component<{ children: ReactNode }, BoundaryState> {
  override state: BoundaryState = { failed: false };

  static getDerivedStateFromError(): BoundaryState {
    return { failed: true };
  }

  override render() {
    if (this.state.failed) {
      return (
        <Crashed
          onReset={() => {
            this.setState({ failed: false });
          }}
        />
      );
    }
    return this.props.children;
  }
}

function Crashed({ onReset }: { onReset: () => void }): ReactNode {
  const { t } = useI18n();
  return (
    <main className="flex h-full">
      <div role="alert" className="m-auto flex max-w-sm flex-col items-center gap-2 p-6 text-center">
        <h1 className="m-0 text-base font-semibold">{t('app.crash.title')}</h1>
        <p className="m-0 text-sm text-muted">{t('app.crash.body')}</p>
        <Button onClick={onReset}>{t('app.crash.reload')}</Button>
      </div>
    </main>
  );
}
