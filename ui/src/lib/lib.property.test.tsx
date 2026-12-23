/** The two hooks that hold data of the vault, as state machines against a model. */
import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BackendError } from '../backend/types';
import { fc } from '../test/property';
import { useAsync, type AsyncState } from './useAsync';
import { REVEAL_TIMEOUT_MS, useReveal } from './useReveal';

describe('useReveal (properties)', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('shows a value for at most the timeout since its last reveal and nothing after the window lost the focus', () => {
    const id = fc.constantFrom('a', 'b', 'c');
    const step = fc.oneof(
      { weight: 3, arbitrary: fc.record({ do: fc.constant('show' as const), id, value: fc.string() }) },
      { weight: 1, arbitrary: fc.record({ do: fc.constant('hide' as const), id }) },
      { weight: 3, arbitrary: fc.record({ do: fc.constant('wait' as const), ms: fc.constantFrom(1, 10_000, REVEAL_TIMEOUT_MS - 1, REVEAL_TIMEOUT_MS) }) },
      { weight: 1, arbitrary: fc.record({ do: fc.constantFrom('blur' as const, 'visibilitychange' as const) }) },
    );
    fc.assert(
      fc.property(fc.array(step, { maxLength: 15 }), (steps) => {
        const { result, unmount } = renderHook(() => useReveal());
        const model = new Map<string, { value: string; until: number }>();
        let now = 0;
        for (const s of steps) {
          act(() => {
            switch (s.do) {
              case 'show':
                result.current.show(s.id, s.value);
                model.set(s.id, { value: s.value, until: now + REVEAL_TIMEOUT_MS });
                break;
              case 'hide':
                result.current.hide(s.id);
                model.delete(s.id);
                break;
              case 'wait':
                vi.advanceTimersByTime(s.ms);
                now += s.ms;
                break;
              case 'blur':
                window.dispatchEvent(new Event('blur'));
                model.clear();
                break;
              case 'visibilitychange':
                document.dispatchEvent(new Event('visibilitychange'));
                model.clear();
            }
          });
          for (const [k, v] of model) {
            if (v.until <= now) {
              model.delete(k);
            }
          }
          expect(Object.fromEntries(result.current.values)).toEqual(Object.fromEntries([...model].map(([k, v]) => [k, v.value])));
          expect(vi.getTimerCount()).toBe(model.size);
        }
        unmount();
        expect(vi.getTimerCount()).toBe(0);
      }),
    );
  });
});

describe('useAsync (properties)', () => {
  it('shows only the result of the newest load, whatever order the answers arrive in', async () => {
    const step = fc.oneof(
      fc.record({ do: fc.constant('reload' as const) }),
      fc.record({ do: fc.constant('switch' as const) }),
      fc.record({ do: fc.constantFrom('resolve' as const, 'reject' as const, 'fail' as const), which: fc.nat() }),
    );
    await fc.assert(
      fc.asyncProperty(fc.array(step, { maxLength: 12 }), async (steps) => {
        const loads: { resolve: (n: number) => void; reject: (e: unknown) => void }[] = [];
        const loader = () => () => new Promise<number>((resolve, reject) => loads.push({ resolve, reject }));
        const { result, rerender, unmount } = renderHook(({ load }) => useAsync(load), { initialProps: { load: loader() } });
        let want: AsyncState<number> = { status: 'loading' };
        let settled = false; // whether the newest load has an answer
        for (const s of steps) {
          if (s.do === 'reload' || s.do === 'switch') {
            act(() => {
              if (s.do === 'reload') {
                result.current.reload();
              } else {
                rerender({ load: loader() });
              }
            });
            settled = false;
            want = want.status === 'ok' ? want : { status: 'loading' };
          } else {
            const i = s.which % loads.length;
            await act(async () => {
              if (s.do === 'resolve') {
                loads[i]!.resolve(i);
              } else {
                loads[i]!.reject(s.do === 'reject' ? new BackendError('locked') : new Error('internal detail'));
              }
              await Promise.resolve();
            });
            if (i === loads.length - 1 && !settled) {
              settled = true;
              want = s.do === 'resolve' ? { status: 'ok', data: i } : { status: 'error', code: s.do === 'reject' ? 'locked' : 'unknown' };
            }
          }
          expect(result.current.state).toEqual(want);
        }
        unmount();
      }),
    );
  });
});
