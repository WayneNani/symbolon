import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';

const TOAST_MS = 4000;

const ToastContext = createContext<(message: string) => void>(() => undefined);

/** A single polite live region for short confirmations ("Passwort kopiert …"). Messages never contain secrets. */
export function ToastProvider({ children }: { children: ReactNode }) {
  const [toast, setToast] = useState<{ message: string; id: number } | null>(null);

  const notify = useCallback((message: string) => {
    setToast((previous) => ({ message, id: (previous?.id ?? 0) + 1 }));
  }, []);

  useEffect(() => {
    if (toast === null) {
      return undefined;
    }
    const timer = setTimeout(() => {
      setToast(null);
    }, TOAST_MS);
    return () => {
      clearTimeout(timer);
    };
  }, [toast]);

  return (
    <ToastContext value={notify}>
      {children}
      <div role="status" aria-live="polite" className="pointer-events-none fixed right-4 bottom-4 z-[60]">
        {toast !== null && (
          <p className="m-0 rounded-lg border border-line bg-panel px-3 py-2 text-sm text-ink shadow-lg">{toast.message}</p>
        )}
      </div>
    </ToastContext>
  );
}

export function useToast(): (message: string) => void {
  return useContext(ToastContext);
}
