import { useCallback, useEffect, useState } from 'react';
import { errorCode, type BackendErrorCode } from '../backend/types';

export type AsyncState<T> =
  | { status: 'loading' }
  | { status: 'ok'; data: T }
  | { status: 'error'; code: BackendErrorCode };

export type Async<T> = { state: AsyncState<T>; reload: () => void };

interface Result<T> {
  load: () => Promise<T>;
  attempt: number;
  state: AsyncState<T>;
}

/**
 * Runs `load` (a stable callback) and tracks its result. While a new load runs, the previous data stays visible
 * (no flicker while typing a search); a previous error turns into "loading". Results of outdated loads are dropped.
 */
export function useAsync<T>(load: () => Promise<T>): Async<T> {
  const [attempt, setAttempt] = useState(0);
  const [result, setResult] = useState<Result<T> | null>(null);

  useEffect(() => {
    let active = true;
    const settle = (state: AsyncState<T>) => {
      if (active) {
        setResult({ load, attempt, state });
      }
    };
    load().then(
      (data) => {
        settle({ status: 'ok', data });
      },
      (error: unknown) => {
        settle({ status: 'error', code: errorCode(error) });
      },
    );
    return () => {
      active = false;
    };
  }, [load, attempt]);

  const reload = useCallback(() => {
    setAttempt((n) => n + 1);
  }, []);

  return { state: current(result, load, attempt), reload };
}

function current<T>(result: Result<T> | null, load: () => Promise<T>, attempt: number): AsyncState<T> {
  if (result === null) {
    return { status: 'loading' };
  }
  const fresh = result.load === load && result.attempt === attempt;
  if (fresh) {
    return result.state;
  }
  return result.state.status === 'ok' ? result.state : { status: 'loading' };
}
