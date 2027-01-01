import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BackendError } from '../backend/types';
import { CopyButton, IconButton, RevealButton } from './iconbutton';
import { ToastProvider } from './toast';

const button = () => screen.getByRole('button');
const icon = () => button().querySelector('path')?.getAttribute('d');

describe('IconButton', () => {
  it('has its label as name and tip and no text', () => {
    render(<IconButton icon="trash" tone="bad" label="Pixel entfernen" />);
    expect(screen.getByRole('button', { name: 'Pixel entfernen' }).dataset['tip']).toBe('Pixel entfernen');
    expect(button().textContent).toBe('');
  });

  it('says whether a secret is shown', () => {
    const { rerender } = render(<RevealButton name="Passwort" shown={false} />);
    const hidden = icon();
    expect(screen.getByRole('button', { name: 'Passwort zeigen', pressed: false })).toBeTruthy();
    rerender(<RevealButton name="Passwort" shown />);
    expect(screen.getByRole('button', { name: 'Passwort verbergen', pressed: true })).toBeTruthy();
    expect(icon()).not.toBe(hidden);
  });
});

describe('CopyButton', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });
  const press = () =>
    act(async () => {
      fireEvent.click(button());
      await Promise.resolve();
    });
  const wait = (ms: number) => {
    act(() => {
      vi.advanceTimersByTime(ms);
    });
  };
  const show = (copy: () => Promise<{ clearsAfterSeconds: number }>) =>
    render(
      <ToastProvider>
        <CopyButton name="Passwort" copy={copy} />
      </ToastProvider>,
    );

  it('shows a check mark until two seconds after the last copy and keeps its name', async () => {
    show(() => Promise.resolve({ clearsAfterSeconds: 30 }));
    const copy = icon();
    await press();
    expect(icon()).not.toBe(copy);
    expect(button().dataset['tip']).toBe('Kopiert');
    expect(screen.getByRole('button', { name: 'Passwort kopieren' })).toBeTruthy();
    expect(screen.getByText('Passwort kopiert · wird in 30 s aus der Zwischenablage gelöscht')).toBeTruthy();
    wait(1500);
    await press();
    wait(1500);
    expect(button().dataset['tip']).toBe('Kopiert');
    wait(500);
    expect(icon()).toBe(copy);
    expect(button().dataset['tip']).toBe('Passwort kopieren');
  });

  it('shows no check mark for a copy that failed', async () => {
    show(() => Promise.reject(new BackendError('unavailable')));
    await press();
    expect(button().dataset['tip']).toBe('Passwort kopieren');
    expect(screen.getByText(/nicht erreichbar/)).toBeTruthy();
  });
});
