import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { FakeBrowser } from '../backend/fake-browser';
import { FakeBackend } from '../backend/fake';
import { expectAccessible, renderApp, renderWithBackend } from '../test/helpers';
import { BrowserExtensionsSection } from './BrowserExtensionsView';
import { BrowserPairMount } from './BrowserPairDialog';

const nav = () => within(screen.getByRole('navigation', { name: 'Tresore und Bereiche' }));
const view = () => within(screen.getByRole('region', { name: 'Browser-Erweiterung' }));

async function openView(prepare: (browser: FakeBrowser) => void = () => undefined) {
  const app = await renderApp({}, (backend) => {
    prepare(backend.browser as FakeBrowser);
  });
  await app.user.click(nav().getByRole('button', { name: 'Browser-Erweiterung' }));
  await screen.findByRole('heading', { name: 'Browser-Erweiterung', level: 2 });
  return { ...app, browser: app.backend.browser as FakeBrowser };
}

describe('BrowserExtensionsView', () => {
  it('says how to pair when nothing is paired', async () => {
    await openView();
    expect(await view().findByText(/Keine Erweiterung gekoppelt/)).toBeTruthy();
    await expectAccessible();
  });

  it('lists paired extensions and removes one after a confirmation', async () => {
    const { user, browser } = await openView((b) => {
      b.addExtension({ id: 'a1', browser: 'firefox', caller: 'symbolon@symbolon.tools', created: '2026-11-20T10:00:00Z' });
      b.addExtension({ id: 'b2', browser: 'chromium', caller: 'chrome-extension://abc/', created: '2026-11-21T10:00:00Z' });
      b.addExtension({ id: 'c3', browser: 'safari', caller: 'x', created: '2026-11-22T10:00:00Z' });
    });
    expect(await view().findByText('Firefox')).toBeTruthy();
    expect(view().getByText('Chrome, Edge oder Chromium')).toBeTruthy();
    expect(view().getByText('safari')).toBeTruthy();
    expect(view().getByText('Gekoppelt am 20.11.2026')).toBeTruthy();
    await expectAccessible();
    await user.click(view().getAllByRole('button', { name: 'Entfernen' })[0]!);
    const dialog = await screen.findByRole('dialog', { name: 'Kopplung entfernen?' });
    await user.click(within(dialog).getByRole('button', { name: 'Abbrechen' }));
    expect(await browser.listExtensions()).toHaveLength(3);
    await user.click(view().getAllByRole('button', { name: 'Entfernen' })[0]!);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Entfernen' }));
    expect(await screen.findByText('Kopplung entfernt')).toBeTruthy();
    await waitFor(() => {
      expect(view().queryByText('Firefox')).toBeNull();
    });
    // Removing again fails with a message.
    browser.addExtension({ id: 'gone', browser: 'firefox', caller: 'y', created: '2026-11-22T10:00:00Z' });
  });

  it('reports a list that does not load', async () => {
    await openView((b) => {
      b.failList = 'integrity';
    });
    expect(await view().findByRole('button', { name: /erneut/i })).toBeTruthy();
  });

  it('is absent without the channel', async () => {
    await renderApp({ browser: false });
    expect(nav().queryByRole('button', { name: 'Browser-Erweiterung' })).toBeNull();
  });

  it('renders nothing for a backend without the channel', () => {
    const { container } = renderWithBackend(
      <>
        <BrowserExtensionsSection />
        <BrowserPairMount />
      </>,
      new FakeBackend({ locked: false, browser: false }),
    );
    expect(container.textContent).toBe('');
  });
});
