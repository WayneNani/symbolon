import { act, render, renderHook, screen } from '@testing-library/react';
import { useCallback, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { BackendError } from '../backend/types';
import { createI18n, de, format, I18nProvider, useI18n, type Messages, type MessageKey } from '../i18n';
import { cn } from './cn';
import { hasMod, shortcutLabel } from './keys';
import { useAsync } from './useAsync';
import { useNow } from './useNow';
import { useQuestion } from './useQuestion';
import { unknownKeys } from '../test/texts';
import { REVEAL_TIMEOUT_MS, useReveal } from './useReveal';

describe('cn', () => {
  it('joins truthy class names', () => {
    expect(cn('a', false, null, undefined, '', 'b')).toBe('a b');
  });
});

describe('useNow', () => {
  it('goes on while the view stays open, and stops with it', () => {
    vi.useFakeTimers({ now: 1_000 });
    try {
      const { result, unmount } = renderHook(useNow);
      expect(result.current).toBe(1_000);
      act(() => {
        vi.advanceTimersByTime(60_000);
      });
      expect(result.current).toBe(61_000);
      unmount();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('keys', () => {
  const t = createI18n(de).t;
  it('uses ⌘ on macOS and Ctrl elsewhere', () => {
    expect(hasMod({ metaKey: true, ctrlKey: false }, 'mac')).toBe(true);
    expect(hasMod({ metaKey: false, ctrlKey: true }, 'mac')).toBe(false);
    expect(hasMod({ metaKey: false, ctrlKey: true }, 'linux')).toBe(true);
    expect(hasMod({ metaKey: true, ctrlKey: false }, 'windows')).toBe(false);
    expect(shortcutLabel('K', 'mac', t)).toBe('⌘K');
    expect(shortcutLabel('K', 'windows', t)).toBe('Strg+K');
  });
});

describe('i18n', () => {
  const i18n = createI18n(de);

  it('formats placeholders and keeps unknown ones visible', () => {
    expect(format('{a} und {b}', { a: 1 })).toBe('1 und {b}');
    expect(format('ohne')).toBe('ohne');
    expect(i18n.t('palette.vault', { name: 'Privat' })).toBe('Tresor „Privat“ öffnen');
    // A value of a newer core, for example alerts.<kind>.title.
    expect(i18n.t('alerts.new-kind.title' as MessageKey)).toBe(de['value.unknown']);
    expect(unknownKeys.splice(0)).toEqual(['alerts.new-kind.title']);
  });

  it('chooses plural forms', () => {
    expect(i18n.tp('detail.versions', 1)).toBe('Verlauf · 1 Version');
    expect(i18n.tp('detail.versions', 4)).toBe('Verlauf · 4 Versionen');
    expect(i18n.tp('detail.sharing.group', 1, { name: 'Ops' })).toBe('Gruppe Ops · 1 Person');
  });

  it('formats relative times in every unit', () => {
    const now = Date.parse('2026-11-20T12:00:00Z');
    const ago = (seconds: number) => i18n.relative(new Date(now - seconds * 1000).toISOString(), now);
    expect(ago(10)).toBe('jetzt');
    expect(ago(120)).toBe('vor 2 Minuten');
    expect(ago(3 * 3600)).toBe('vor 3 Stunden');
    expect(ago(86_400)).toBe('gestern');
    expect(ago(14 * 86_400)).toBe('vor 2 Wochen');
    expect(ago(61 * 86_400)).toBe('vor 2 Monaten');
    expect(ago(400 * 86_400)).toBe('letztes Jahr');
  });

  it('formats dates and file sizes', () => {
    expect(i18n.date('2026-11-20T12:00:00Z')).toBe('20.11.2026');
    expect(i18n.size(0)).toBe('0 Byte');
    expect(i18n.size(999)).toBe('999 Byte');
    expect(i18n.size(2048)).toBe('2 kB');
    expect(i18n.size(482_133)).toBe('482,1 kB');
    expect(i18n.size(1_843_200)).toBe('1,8 MB');
    expect(i18n.size(3_200_000_000)).toBe('3,2\u00a0GB');
  });

  it('provides another catalogue through the provider', () => {
    const en: Messages = { ...de, 'meta.locale': 'en-GB', 'nav.all': 'All items' };
    function Probe() {
      const { t, locale } = useI18n();
      return (
        <p>
          {t('nav.all')} {locale}
        </p>
      );
    }
    render(
      <I18nProvider messages={en}>
        <Probe />
      </I18nProvider>,
    );
    expect(screen.getByText('All items en-GB')).toBeTruthy();
  });
});

describe('useQuestion', () => {
  it('shows the open question after every event, and an answered one never again', async () => {
    let open: { id: string } | null = { id: 'a' };
    let event: () => void = () => undefined;
    const off = vi.fn();
    const { result, unmount } = renderHook(() =>
      useQuestion(
        useCallback(() => (open === null ? Promise.reject(new BackendError('locked')) : Promise.resolve(open)), []),
        useCallback((changed) => {
          event = changed;
          return off;
        }, []),
      ),
    );
    const next = (question: typeof open) =>
      act(async () => {
        open = question;
        event();
        await Promise.resolve();
      });
    await act(() => Promise.resolve());
    expect(result.current.question).toEqual({ id: 'a' });
    act(() => {
      result.current.done('a');
    });
    expect(result.current.question).toBeNull();
    await next({ id: 'a' }); // the backend has not taken the answer yet
    expect(result.current.question).toBeNull();
    await next({ id: 'b' });
    expect(result.current.question).toEqual({ id: 'b' });
    await next(null); // nothing else waits: it goes by itself
    expect(result.current.question).toBeNull();
    await next({ id: 'c' });
    await next({ id: 'd' });
    expect(result.current).toMatchObject({ question: { id: 'c' }, ended: true });
    await next({ id: 'e' });
    expect(result.current).toMatchObject({ question: { id: 'c' }, ended: true });
    act(() => {
      result.current.done('c');
    });
    expect(result.current).toMatchObject({ question: { id: 'e' }, ended: false });
    unmount();
    expect(off).toHaveBeenCalledOnce();
  });
});

describe('useAsync', () => {
  it('loads, reloads keeping data visible and reports errors', async () => {
    let result: Promise<string> = Promise.resolve('eins');
    const { result: hook } = renderHook(() => {
      const load = useCallback(() => result, []);
      return useAsync(load);
    });
    expect(hook.current.state).toEqual({ status: 'loading' });
    await act(async () => {
      await result;
    });
    expect(hook.current.state).toEqual({ status: 'ok', data: 'eins' });

    let resolve: (value: string) => void = () => undefined;
    result = new Promise((r) => {
      resolve = r;
    });
    act(() => {
      hook.current.reload();
    });
    expect(hook.current.state).toEqual({ status: 'ok', data: 'eins' });
    await act(async () => {
      resolve('zwei');
      await result;
    });
    expect(hook.current.state).toEqual({ status: 'ok', data: 'zwei' });

    result = Promise.reject(new BackendError('integrity'));
    await act(async () => {
      hook.current.reload();
      await result.catch(() => undefined);
    });
    expect(hook.current.state).toEqual({ status: 'error', code: 'integrity' });

    result = new Promise(() => undefined);
    act(() => {
      hook.current.reload();
    });
    expect(hook.current.state).toEqual({ status: 'loading' });
  });

  it('drops results of outdated loads', async () => {
    let finishFirst: (value: string) => void = () => undefined;
    const first = new Promise<string>((r) => {
      finishFirst = r;
    });
    const { result: hook, rerender } = renderHook(({ which }: { which: number }) => {
      const load = useCallback(() => (which === 1 ? first : Promise.resolve('zweite')), [which]);
      return useAsync(load);
    }, { initialProps: { which: 1 } });
    rerender({ which: 2 });
    await act(async () => {
      finishFirst('erste');
      await first;
    });
    expect(hook.current.state).toEqual({ status: 'ok', data: 'zweite' });
  });
});

describe('useReveal', () => {
  it('hides values after the timeout, on blur, on visibility change and on demand', () => {
    vi.useFakeTimers();
    const { result } = renderHook(() => useReveal());
    act(() => {
      result.current.show('a', 'geheim');
      result.current.show('b', 'zwei');
    });
    expect(result.current.values.get('a')).toBe('geheim');
    act(() => {
      result.current.hide('b');
    });
    expect(result.current.values.has('b')).toBe(false);
    act(() => {
      vi.advanceTimersByTime(REVEAL_TIMEOUT_MS);
    });
    expect(result.current.values.size).toBe(0);

    act(() => {
      result.current.show('a', 'geheim');
      result.current.show('a', 'geheim');
    });
    act(() => {
      window.dispatchEvent(new Event('blur'));
    });
    expect(result.current.values.size).toBe(0);

    act(() => {
      result.current.show('a', 'geheim');
    });
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    expect(result.current.values.size).toBe(0);
  });

  it('clears pending timers on unmount', () => {
    vi.useFakeTimers();
    const { result, unmount } = renderHook(() => useReveal(1000));
    act(() => {
      result.current.show('a', 'geheim');
    });
    unmount();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('works inside a component that re-renders', () => {
    function Probe() {
      const reveal = useReveal();
      const [count, setCount] = useState(0);
      return (
        <button
          type="button"
          onClick={() => {
            reveal.show('x', `v${count}`);
            setCount(count + 1);
          }}
        >
          {reveal.values.get('x') ?? 'leer'}
        </button>
      );
    }
    render(<Probe />);
    act(() => {
      screen.getByRole('button').click();
    });
    expect(screen.getByRole('button').textContent).toBe('v0');
  });
});
