import { createContext, useEffect, useState } from 'react';
import { useAsync } from './useAsync';

/** Around a dialog of useQuestion: its question is over. DialogContent then says so, and useArmed enables nothing. */
export const QuestionEnded = createContext(false);

/**
 * The question the backend has open: read by `load` now and on every event of `subscribe` (both stable callbacks).
 * null without one, when it cannot be read and once `done` was called for it. No other question takes its place by itself:
 * if it ended without an answer and the next one is there, it stays with `ended` until `done`, unless the next one `follows`
 * from it.
 */
export function useQuestion<T extends { id: string }>(
  load: () => Promise<T | null>,
  subscribe: (changed: () => void) => () => void,
  follows: (next: T, shown: T) => boolean = () => false,
): { question: T | null; ended: boolean; done: (id: string) => void } {
  const { state, reload } = useAsync(load);
  const [answered, setAnswered] = useState<string | null>(null);
  const [shown, setShown] = useState<T | null>(null);
  useEffect(() => subscribe(reload), [subscribe, reload]);
  const loaded = state.status === 'ok' ? state.data : null;
  const open = loaded?.id === answered ? null : loaded;
  const ended = open !== null && shown !== null && shown.id !== open.id && shown.id !== answered && !follows(open, shown);
  const question = ended ? shown : open;
  if (question !== shown) {
    setShown(question);
  }
  return { question, ended, done: setAnswered };
}
