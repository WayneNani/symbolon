import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { BrowserPairingRequest } from '../backend/browser-types';
import { FAKE_APP_CODE, FAKE_EXTENSION_CODE, type FakeBrowser } from '../backend/fake-browser';
import { expectAccessible, findInDom, renderApp } from '../test/helpers';
import { BrowserPairDialog } from './BrowserPairDialog';
import { ARM_MS } from '../lib/useArmed';

const NOW = Date.parse('2026-11-23T10:00:00Z');

const request: BrowserPairingRequest = {
  id: '3',
  browser: 'chromium',
  caller: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop/',
  program: '/opt/google/chrome/chrome',
  triesLeft: 3,
  expiresAt: new Date(NOW + 120_000).toISOString(),
};

afterEach(() => {
  vi.useRealTimers();
});

function renderDialog(fields: Partial<BrowserPairingRequest> = {}, answer = vi.fn()) {
  vi.useFakeTimers({ shouldAdvanceTime: true, now: NOW });
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
  const onPaired = vi.fn();
  const onDeny = vi.fn();
  render(<BrowserPairDialog request={{ ...request, ...fields }} onAnswer={answer} onPaired={onPaired} onDeny={onDeny} />);
  return { user, onPaired, onDeny, answer };
}

const button = (name: string) => screen.getByRole<HTMLButtonElement>('button', { name });
const codeInput = () => screen.getByLabelText<HTMLInputElement>('Code aus der Erweiterung');

describe('BrowserPairDialog', () => {
  it('shows who asks, never a code, focuses the code field and arms "Koppeln" with eight digits', async () => {
    const answer = vi.fn().mockResolvedValue({ paired: true, code: '615204', triesLeft: 3 });
    const { user, onPaired } = renderDialog({}, answer);
    const dialog = screen.getByRole('dialog', { name: 'Browser-Erweiterung koppeln?' });
    expect(within(dialog).getByText('Chrome, Edge oder Chromium')).toBeTruthy();
    expect(within(dialog).getByText(request.caller)).toBeTruthy();
    expect(within(dialog).getByText('/opt/google/chrome/chrome')).toBeTruthy();
    expect(within(dialog).getByText('Wird in 120 s abgelehnt')).toBeTruthy();
    expect(document.activeElement).toBe(codeInput());
    expect(button('Koppeln').disabled).toBe(true);
    await expectAccessible();
    act(() => {
      vi.advanceTimersByTime(ARM_MS);
    });
    await user.type(codeInput(), '4821 390');
    expect(button('Koppeln').disabled).toBe(true);
    await user.type(codeInput(), '7');
    expect(button('Koppeln').disabled).toBe(false);
    await user.click(button('Koppeln'));
    expect(answer).toHaveBeenCalledWith('48213907');
    await waitFor(() => {
      expect(onPaired).toHaveBeenCalledWith('615204');
    });
  });

  it('pairs neither in the first second nor twice at a time', async () => {
    let settle: (a: { paired: boolean; code: string; triesLeft: number }) => void = () => undefined;
    const answer = vi.fn().mockImplementation(() => new Promise((resolve) => {
      settle = resolve;
    }));
    const { user } = renderDialog({}, answer);
    fireEvent.change(codeInput(), { target: { value: '48213907' } });
    expect(button('Koppeln').disabled).toBe(true);
    await user.type(codeInput(), '{Enter}');
    expect(answer).not.toHaveBeenCalled();
    act(() => {
      vi.advanceTimersByTime(ARM_MS);
    });
    await user.type(codeInput(), '{Enter}');
    expect(answer).toHaveBeenCalledTimes(1);
    expect(button('Koppeln').disabled).toBe(true);
    await user.type(codeInput(), '{Enter}');
    expect(answer).toHaveBeenCalledTimes(1);
    act(() => {
      settle({ paired: false, code: '', triesLeft: 2 });
    });
    expect(await screen.findByRole('alert')).toBeTruthy();
    fireEvent.change(codeInput(), { target: { value: '48213908' } });
    expect(button('Koppeln').disabled).toBe(false);
  });

  it('reports a wrong code with the tries left and denies on Escape', async () => {
    const answer = vi.fn().mockResolvedValueOnce({ paired: false, code: '', triesLeft: 1 });
    const { user, onDeny } = renderDialog({ browser: 'firefox', program: '' }, answer);
    expect(screen.getByText('Firefox')).toBeTruthy();
    expect(screen.getByText('unbekannt')).toBeTruthy();
    act(() => {
      vi.advanceTimersByTime(ARM_MS);
    });
    await user.type(codeInput(), '00000000{Enter}');
    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(screen.getByText('Der Code stimmt nicht. Noch 1 Versuch.')).toBeTruthy();
    expect(codeInput().value).toBe('');
    await user.click(button('Ablehnen'));
    await user.keyboard('{Escape}');
    expect(onDeny).toHaveBeenCalledTimes(2);
  });

  it('denies when the backend refuses the answer, shows other browsers as reported, counts down to zero', async () => {
    const answer = vi.fn().mockRejectedValue(new Error('not-found'));
    const { user, onDeny } = renderDialog({ browser: 'other' }, answer);
    expect(screen.getByText('other')).toBeTruthy();
    act(() => {
      vi.advanceTimersByTime(200_000);
    });
    expect(screen.getByText('Wird in 0 s abgelehnt')).toBeTruthy();
    await user.type(codeInput(), '12345678{Enter}');
    await waitFor(() => {
      expect(onDeny).toHaveBeenCalled();
    });
  });
});

describe('BrowserPairHost', () => {
  it('opens on a request, pairs and shows the code for the extension until closed', async () => {
    const { backend, user } = await renderApp({ now: () => Date.now() });
    const browser = backend.browser as FakeBrowser;
    act(() => {
      browser.request();
    });
    const dialog = await screen.findByRole('dialog', { name: 'Browser-Erweiterung koppeln?' });
    expect(findInDom(FAKE_EXTENSION_CODE).text).toBe(false);
    await user.type(within(dialog).getByLabelText('Code aus der Erweiterung'), FAKE_EXTENSION_CODE);
    await waitFor(
      () => {
        expect(within(dialog).getByRole<HTMLButtonElement>('button', { name: 'Koppeln' }).disabled).toBe(false);
      },
      { timeout: ARM_MS + 1000 },
    );
    await user.click(within(dialog).getByRole('button', { name: 'Koppeln' }));
    const done = await screen.findByRole('dialog', { name: 'Fast fertig' });
    // The backend's dialog is over; another event keeps the code on screen.
    await act(async () => {
      browser.expire();
      await Promise.resolve();
    });
    expect(screen.getByRole('dialog', { name: 'Fast fertig' })).toBeTruthy();
    expect(within(done).getByTestId('app-code').textContent).toBe(`${FAKE_APP_CODE.slice(0, 3)} ${FAKE_APP_CODE.slice(3)}`);
    await expectAccessible();
    await user.click(within(done).getByRole('button', { name: 'Fertig' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(await browser.listExtensions()).toHaveLength(1);
  });

  it('shows a request that was there before the app was unlocked', async () => {
    await renderApp({ now: () => Date.now() }, (backend) => {
      (backend.browser as FakeBrowser).request();
    });
    expect(await screen.findByRole('dialog', { name: 'Browser-Erweiterung koppeln?' })).toBeTruthy();
  });

  it('closes when the backend ends the dialog and ignores a denial it no longer takes', async () => {
    const { backend, user } = await renderApp({ now: () => Date.now() });
    const browser = backend.browser as FakeBrowser;
    act(() => {
      browser.request();
    });
    await screen.findByRole('dialog');
    act(() => {
      browser.expire();
    });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    act(() => {
      browser.request();
    });
    await screen.findByRole('dialog');
    await user.click(screen.getByRole('button', { name: 'Ablehnen' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(await browser.getPairing()).toBeNull();
    // A stale dialog: the denial is "not-found" and ignored.
    act(() => {
      browser.request();
    });
    await screen.findByRole('dialog');
    vi.spyOn(browser, 'denyPairing').mockRejectedValueOnce(new Error('not-found'));
    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('keeps a request that ended until the user closes it, and only then shows the next one', async () => {
    const { backend, user } = await renderApp({ now: () => Date.now() });
    const browser = backend.browser as FakeBrowser;
    act(() => {
      browser.request();
    });
    await screen.findByRole('dialog');
    await user.type(codeInput(), FAKE_EXTENSION_CODE);
    await waitFor(
      () => {
        expect(button('Koppeln').disabled).toBe(false);
      },
      { timeout: ARM_MS + 1000 },
    );
    act(() => {
      browser.expire();
      browser.request();
    });
    expect((await screen.findByRole('alert')).textContent).toBe('Diese Frage ist nicht mehr offen. Nach „Schließen“ kommt die nächste.');
    expect(codeInput().value).toBe(FAKE_EXTENSION_CODE);
    expect(screen.queryByText(/Wird in/)).toBeNull();
    expect(button('Koppeln').disabled).toBe(true);
    await user.click(button('Schließen'));
    expect(screen.queryByRole('alert')).toBeNull();
    expect(codeInput().value).toBe('');
    expect(await browser.getPairing()).not.toBeNull();
  });

  it('shows nothing when the backend refuses to report and without a channel', async () => {
    const { backend } = await renderApp({ now: () => Date.now() });
    const browser = backend.browser as FakeBrowser;
    vi.spyOn(browser, 'getPairing').mockRejectedValue(new Error('locked'));
    act(() => {
      browser.request();
    });
    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});
