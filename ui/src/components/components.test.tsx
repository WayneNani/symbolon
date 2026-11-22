import { act, render, renderHook, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { useAppInfo, useBackend } from '../backend/context';
import { ACCENT_COLORS } from '../backend/types';
import { Avatar, toneFor } from './common';
import { ToastProvider, useToast } from './toast';

describe('common components', () => {
  it('derives a stable tone from the title', () => {
    expect(toneFor('Forgejo')).toBe(toneFor('Forgejo'));
    expect(ACCENT_COLORS).toContain(toneFor(''));
  });

  it('shows the first letter or a placeholder', () => {
    const { container, rerender } = render(<Avatar title=" ärger" />);
    expect(container.textContent).toBe('Ä');
    rerender(<Avatar title="  " />);
    expect(container.textContent).toBe('?');
    expect(screen.queryByRole('img')).toBeNull();
  });
});

describe('providers', () => {
  it('requires a BackendProvider', () => {
    expect(() => renderHook(() => useBackend())).toThrow('BackendProvider missing');
    expect(() => renderHook(() => useAppInfo())).toThrow('BackendProvider missing');
  });

  it('has a silent toast outside the provider', () => {
    const { result } = renderHook(() => useToast());
    expect(() => {
      result.current('ignored');
    }).not.toThrow();
  });
});

describe('toast', () => {
  it('shows the latest message for four seconds', () => {
    vi.useFakeTimers();
    let notify: (message: string) => void = () => undefined;
    function Probe() {
      notify = useToast();
      return null;
    }
    render(
      <ToastProvider>
        <Probe />
      </ToastProvider>,
    );
    const region = screen.getByRole('status');
    act(() => {
      notify('eins');
      notify('zwei');
    });
    expect(region.textContent).toBe('zwei');
    act(() => {
      vi.advanceTimersByTime(3999);
    });
    expect(region.textContent).toBe('zwei');
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(region.textContent).toBe('');
  });
});
