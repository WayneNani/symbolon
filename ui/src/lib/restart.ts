import { createContext, useContext } from 'react';

/**
 * Loads the app shell again: setup state and lock state (after the account was deleted the setup shows). A notice is
 * shown above the setup; the call works after the caller unmounted (a lock event may come first).
 */
export type Restart = (notice?: string) => void;

export const RestartContext = createContext<Restart | null>(null);

/** The restart of the app shell; null outside it. */
export function useRestart(): Restart | null {
  return useContext(RestartContext);
}
