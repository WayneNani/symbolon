import { useEffect, useState } from 'react';
import { useAsync } from './useAsync';

/**
 * The question the backend has open: read by `load` now and on every event of `subscribe` (both stable callbacks).
 * null without one and once `done` was called for it, also when it cannot be read.
 */
export function useQuestion<T extends { id: string }>(
  load: () => Promise<T | null>,
  subscribe: (changed: () => void) => () => void,
): { question: T | null; done: (id: string) => void } {
  const { state, reload } = useAsync(load);
  const [answered, setAnswered] = useState<string | null>(null);
  useEffect(() => subscribe(reload), [subscribe, reload]);
  const open = state.status === 'ok' ? state.data : null;
  return { question: open?.id === answered ? null : open, done: setAnswered };
}
