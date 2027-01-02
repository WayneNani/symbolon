import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { BrokenChain } from '../backend/types';
import { expectAccessible, renderApp } from '../test/helpers';
import { BrokenChainDialog } from './BrokenChainDialog';
import { ARM_MS } from '../lib/useArmed';

const question: BrokenChain = { id: '3', vault: 'Ops', change: 12, hash: 'bb0c'.repeat(16), reason: 'malformed' };
const TITLE = 'Beschädigte Änderungen in „Ops“ bestätigen?';

afterEach(() => {
  vi.useRealTimers();
});

const button = (name: string) => screen.getByRole<HTMLButtonElement>('button', { name });

describe('BrokenChainDialog', () => {
  it('says what a yes means, focuses the no and arms the yes after a moment', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
    const onAnswer = vi.fn();
    render(<BrokenChainDialog question={question} onAnswer={onAnswer} />);
    const text = screen.getByRole('dialog', { name: TITLE }).textContent;
    for (const part of ['Nummer 12', question.hash, 'endgültig', 'nie wieder benutzen', 'Schaden nur dir', 'neuer Tresor']) {
      expect(text).toContain(part);
    }
    expect(document.activeElement).toBe(button('Nicht bestätigen'));
    expect(button('Endgültig bestätigen').disabled).toBe(true);
    await expectAccessible();
    act(() => {
      vi.advanceTimersByTime(ARM_MS);
    });
    await user.click(button('Endgültig bestätigen'));
    await user.click(button('Nicht bestätigen'));
    await user.keyboard('{Escape}');
    expect(onAnswer.mock.calls).toEqual([[true], [false], [false]]);
  });
});

describe('BrokenChainMount', () => {
  it('shows each question of a running operation once and passes the answer', async () => {
    const { user, backend } = await renderApp();
    expect(screen.queryByRole('dialog')).toBeNull();
    act(() => {
      backend.askBroken(question);
    });
    await user.click(within(await screen.findByRole('dialog', { name: TITLE })).getByRole('button', { name: 'Nicht bestätigen' }));
    expect(backend.brokenAnswers).toEqual([false]);
    act(() => {
      backend.askBroken({ ...question, id: '4', reason: 'invalid' });
    });
    expect(await screen.findByText(/Unterschrift, Berechtigung/)).toBeTruthy();
    act(() => {
      backend.askBroken(null); // a lock closed it
    });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
  });

  it('keeps a question that ended until the user closes it, and only then shows the next one', async () => {
    const { user, backend } = await renderApp();
    act(() => {
      backend.askBroken(question);
    });
    await screen.findByRole('dialog', { name: TITLE });
    await waitFor(
      () => {
        expect(button('Endgültig bestätigen').disabled).toBe(false);
      },
      { timeout: ARM_MS + 1000 },
    );
    act(() => {
      backend.askBroken({ ...question, id: '4', vault: 'Familie' });
    });
    expect((await screen.findByRole('alert')).textContent).toBe('Diese Frage ist nicht mehr offen. Nach „Schließen“ kommt die nächste.');
    expect(screen.getByRole('dialog', { name: TITLE })).toBeTruthy();
    expect(button('Endgültig bestätigen').disabled).toBe(true);
    await user.click(button('Schließen'));
    expect(screen.getByRole('dialog', { name: /Familie/ })).toBeTruthy();
    expect(button('Endgültig bestätigen').disabled).toBe(true);
    expect(backend.brokenAnswers).toEqual([]);
  });

  it('asks beside the lock screen, where the unlock waits for the answer', async () => {
    const { user, backend } = await renderApp({ locked: true });
    const unlock = await screen.findByRole('button', { name: /entsperren/ });
    vi.spyOn(backend, 'unlock').mockImplementation(() => {
      backend.askBroken(question);
      return new Promise(() => undefined);
    });
    await user.click(unlock);
    const dialog = within(await screen.findByRole('dialog', { name: TITLE }));
    await user.click(dialog.getByRole('button', { name: 'Nicht bestätigen' }));
    expect(backend.brokenAnswers).toEqual([false]);
    expect(await backend.getLockState()).toBe('locked');
  });

  it('drops a question that is gone or cannot be read', async () => {
    const { user, backend } = await renderApp();
    act(() => {
      backend.askBroken(question);
    });
    const no = within(await screen.findByRole('dialog')).getByRole('button', { name: 'Nicht bestätigen' });
    backend.setFailure('answerBrokenChain', 'not-found');
    await user.click(no);
    expect(screen.queryByRole('dialog')).toBeNull();
    backend.setFailure('getBrokenChain', 'unavailable');
    act(() => {
      backend.askBroken(question);
    });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(backend.brokenAnswers).toEqual([]);
    backend.setFailure('answerBrokenChain', null);
    await expect(backend.answerBrokenChain('99', true)).rejects.toMatchObject({ code: 'not-found' });
  });
});
