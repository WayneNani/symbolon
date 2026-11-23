import { useCallback, useEffect, useRef, useState } from 'react';

/** How long a revealed value stays visible (milliseconds). */
export const REVEAL_TIMEOUT_MS = 30_000;

/**
 * Holds revealed secret values in memory only while they are shown. A value is hidden again after `timeoutMs`,
 * when the window loses focus or becomes hidden, and when the component unmounts (lock, other item). Hiding drops
 * the reference; JavaScript strings cannot be wiped, so the backend keeps reveals short-lived and on demand.
 */
export function useReveal<T = string>(timeoutMs: number = REVEAL_TIMEOUT_MS) {
  const [values, setValues] = useState<ReadonlyMap<string, T>>(() => new Map());
  const timers = useRef(new Map<string, ReturnType<typeof setTimeout>>());

  const hide = useCallback((id: string) => {
    clearTimeout(timers.current.get(id));
    timers.current.delete(id);
    setValues((previous) => {
      const next = new Map(previous);
      next.delete(id);
      return next;
    });
  }, []);

  const hideAll = useCallback(() => {
    for (const timer of timers.current.values()) {
      clearTimeout(timer);
    }
    timers.current.clear();
    setValues(new Map());
  }, []);

  const show = useCallback(
    (id: string, value: T) => {
      clearTimeout(timers.current.get(id));
      timers.current.set(
        id,
        setTimeout(() => {
          hide(id);
        }, timeoutMs),
      );
      setValues((previous) => new Map(previous).set(id, value));
    },
    [hide, timeoutMs],
  );

  useEffect(() => {
    const pending = timers.current;
    window.addEventListener('blur', hideAll);
    document.addEventListener('visibilitychange', hideAll);
    return () => {
      window.removeEventListener('blur', hideAll);
      document.removeEventListener('visibilitychange', hideAll);
      for (const timer of pending.values()) {
        clearTimeout(timer);
      }
    };
  }, [hideAll]);

  return { values, show, hide };
}
