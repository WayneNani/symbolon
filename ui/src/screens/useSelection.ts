import { useCallback, useMemo, useState } from 'react';
import type { ItemSummary } from '../backend/types';
import type { AsyncState } from '../lib/useAsync';

/** The items picked in the list for an action on several of them. */
export interface Selection {
  /** Ids; null while nothing is being selected. */
  picked: ReadonlySet<string> | null;
  /** How many items the list shows. */
  shown: number;
  /** How many items the list stopped showing since the last pick: they are not picked any more. */
  dropped: number;
  start: () => void;
  end: () => void;
  all: () => void;
  none: () => void;
  toggle: (itemId: string) => void;
}

interface State {
  picked: ReadonlySet<string>;
  dropped: number;
}

/** Keeps a selection that only ever holds items the list shows (docs/desktop.md, "Mehrere Einträge"). */
export function useSelection(items: AsyncState<ItemSummary[]>): Selection {
  const [state, setState] = useState<State | null>(null);
  const shown = items.status === 'ok' ? items.data : null;
  const [seen, setSeen] = useState(shown);
  if (shown !== null && shown !== seen) {
    setSeen(shown);
    if (state !== null) {
      const picked = new Set(shown.map((item) => item.id).filter((id) => state.picked.has(id)));
      setState({ picked, dropped: state.dropped + state.picked.size - picked.size });
    }
  }
  const all = useCallback(() => {
    setState({ picked: new Set(shown?.map((item) => item.id)), dropped: 0 });
  }, [shown]);
  const none = useCallback(() => {
    setState({ picked: new Set(), dropped: 0 });
  }, []);
  const end = useCallback(() => {
    setState(null);
  }, []);
  const toggle = useCallback((itemId: string) => {
    setState((old) => {
      const picked = new Set(old?.picked);
      if (!picked.delete(itemId)) {
        picked.add(itemId);
      }
      return { picked, dropped: 0 };
    });
  }, []);
  return useMemo(
    () => ({ picked: state?.picked ?? null, shown: shown?.length ?? 0, dropped: state?.dropped ?? 0, start: none, end, all, none, toggle }),
    [state, shown, end, all, none, toggle],
  );
}
