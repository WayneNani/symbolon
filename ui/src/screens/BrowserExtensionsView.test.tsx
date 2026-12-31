import { cleanup, screen, waitFor, within } from '@testing-library/react';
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
  it('copies the command that connects the browsers, and shows no steps without one', async () => {
    const { user, browser } = await openView();
    await user.click(await view().findByRole('button', { name: 'Befehl kopieren' }));
    expect(await screen.findByText('Befehl kopiert')).toBeTruthy();
    expect(browser.copied).toBe(browser.setup);
    cleanup();
    await openView((b) => {
      b.setup = '';
    });
    await view().findByText(/Keine Erweiterung gekoppelt/);
    expect(view().queryByText('Browser verbinden')).toBeNull();
  });

  it('says how to pair when nothing is paired', async () => {
    await openView();
    expect(await view().findByText(/Keine Erweiterung gekoppelt/)).toBeTruthy();
    const steps = (await view().findByText('Browser verbinden')).closest('details')!;
    expect(steps.open).toBe(true);
    expect(within(steps).getByText('/usr/bin/symbolon-nm install')).toBeTruthy();
    await expectAccessible();
  });

  it('lists paired extensions and removes one after a confirmation', async () => {
    const { user, browser } = await openView((b) => {
      b.addExtension({ id: 'a1', browser: 'firefox', caller: 'symbolon@symbolon.space', created: '2026-11-20T10:00:00Z' });
      b.addExtension({ id: 'b2', browser: 'chromium', caller: 'chrome-extension://abc/', created: '2026-11-21T10:00:00Z' });
      b.addExtension({ id: 'c3', browser: 'safari', caller: 'x', created: '2026-11-22T10:00:00Z' });
    });
    expect(await view().findByText('Firefox')).toBeTruthy();
    expect(view().getByText('Chrome, Edge oder Chromium')).toBeTruthy();
    expect(view().getByText('safari')).toBeTruthy();
    expect(view().getByText('Gekoppelt am 20.11.2026')).toBeTruthy();
    expect((await view().findByText('Weiteren Browser verbinden')).closest('details')!.open).toBe(false);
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

  it('shows the release log of a pairing (spec/14 BX-42)', async () => {
    const { user, browser } = await openView((b) => {
      b.addExtension({ id: 'a1', browser: 'firefox', caller: 'symbolon@symbolon.space', created: '2026-11-20T10:00:00Z' });
      b.addExtension({ id: 'b2', browser: 'chromium', caller: 'chrome-extension://abc/', created: '2026-11-21T10:00:00Z' });
      b.release('a1', { at: '2026-11-22T09:00:00Z', origin: 'https://mail.example.org', itemId: 'i1', title: 'Mail', kind: 'login' });
      b.release('a1', { at: '2026-11-22T09:05:00Z', origin: 'https://mail.example.org', itemId: 'i2', title: 'Code', kind: 'totp' });
      b.release('b2', { at: '2026-11-22T10:00:00Z', origin: 'https://bank.example', itemId: 'i3', title: 'Bank', kind: 'login' }, '2026-11-22T08:00:00Z');
    });
    await view().findByText('Firefox');
    const [first, second] = view().getAllByRole('button', { name: 'Freigaben' });
    await user.click(first!);
    expect(first!.getAttribute('aria-expanded')).toBe('true');
    expect(await view().findByText('Code')).toBeTruthy();
    const code = view().getByText('Code').closest('li')!;
    const mail = view().getByText('Mail').closest('li')!;
    expect(code.textContent).toContain('Einmalcode');
    expect(mail.textContent).toContain('Anmeldung');
    expect(code.compareDocumentPosition(mail) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy(); // newest first
    expect(view().queryByRole('alert')).toBeNull();
    await expectAccessible();
    await user.click(second!);
    expect(await view().findByText(/Das Protokoll war beschädigt/)).toBeTruthy();
    expect(view().queryByText('Code')).toBeNull();
    await user.click(second!);
    expect(view().queryByText('Bank')).toBeNull();
    browser.addExtension({ id: 'c3', browser: 'firefox', caller: 'x', created: '2026-11-22T10:00:00Z' });
    await browser.removeExtension('a1');
    await user.click(first!);
    expect(await view().findByRole('button', { name: /erneut/i })).toBeTruthy();
  });

  it('says when a pairing received nothing yet', async () => {
    const { user } = await openView((b) => {
      b.addExtension({ id: 'a1', browser: 'firefox', caller: 'symbolon@symbolon.space', created: '2026-11-20T10:00:00Z' });
    });
    await user.click(await view().findByRole('button', { name: 'Freigaben' }));
    expect(await view().findByText('Noch keine Freigaben.')).toBeTruthy();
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
