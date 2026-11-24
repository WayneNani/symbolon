import { useCallback, useEffect, useState } from 'react';
import type { IconBackend } from '../backend/icon-types';
import type { ItemSummary } from '../backend/types';
import type { AsyncState } from '../lib/useAsync';

const NONE: Readonly<Record<string, string>> = {};

const ignore = () => undefined;

/**
 * The cached website icons of the listed items (spec/19 IC-12) and their background refresh (IC-8): once on mount,
 * that is after an unlock, and whenever `refresh` is called (after a sync, after the setting changed). Icons are
 * cosmetic: errors are ignored and the list keeps its letter avatars. Showing items never triggers a request;
 * `getItemIcons` only reads the backend's cache.
 */
export function useItemIcons(
  icons: IconBackend | undefined,
  items: AsyncState<ItemSummary[]>,
): { icons: Readonly<Record<string, string>>; refresh: () => void } {
  const [round, setRound] = useState(0);
  const [loaded, setLoaded] = useState(NONE);
  // Stable while the list does not reload (useAsync keeps the state object).
  const listed = items.status === 'ok' ? items.data : null;

  useEffect(() => {
    if (icons === undefined) {
      return undefined;
    }
    if (listed === null) {
      return undefined;
    }
    let active = true;
    icons.getItemIcons(listed.map((item) => item.id)).then((map) => {
      if (active) {
        setLoaded(map);
      }
    }, ignore);
    return () => {
      active = false;
    };
  }, [icons, listed, round]);

  const refresh = useCallback(() => {
    if (icons === undefined) {
      return;
    }
    const reload = () => {
      setRound((n) => n + 1);
    };
    icons.refresh().then(reload, reload);
  }, [icons]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  return { icons: loaded, refresh };
}
