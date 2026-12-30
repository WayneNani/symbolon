import { render, screen, within, type RenderResult } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import type { ReactNode } from 'react';
import { expect, vi } from 'vitest';
import { App } from '../App';
import { BackendProvider } from '../backend/context';
import { FakeBackend, type FakeOptions } from '../backend/fake';
import { FAKE_KEY_PIN } from '../backend/fake-securitykey';
import type { AppInfo } from '../backend/types';
import { ToastProvider } from '../components/toast';

/**
 * Runs axe-core on the whole document (dialogs render in portals) and fails with a readable list of violations.
 * color-contrast needs real layout and is checked in the browser, not in jsdom (README.md, "Accessibility").
 */
export async function expectAccessible(): Promise<void> {
  const results = await axe.run(document, { rules: { 'color-contrast': { enabled: false } } });
  const violations = results.violations.map(
    (violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(' ')).join(' | ')}`,
  );
  expect(violations).toEqual([]);
}

/** Where a string occurs in the document: in text nodes, in any attribute, in form control values. */
export function findInDom(value: string): { text: boolean; attribute: boolean; formValue: boolean } {
  const elements = Array.from(document.querySelectorAll('*'));
  return {
    text: document.body.textContent.includes(value),
    attribute: elements.some((element) => Array.from(element.attributes).some((attr) => attr.value.includes(value))),
    formValue: Array.from(document.querySelectorAll('input, textarea')).some((element) =>
      (element as HTMLInputElement).value.includes(value),
    ),
  };
}

export const unlockedInfo: AppInfo = { platform: 'linux', unlockMethod: 'polkit', preview: false };

/** Renders the full app on an unlocked FakeBackend and waits for the main view. */
export async function renderApp(options: FakeOptions = {}, prepare: (backend: FakeBackend) => void = () => undefined) {
  const backend = new FakeBackend({ locked: false, info: { preview: false }, ...options });
  prepare(backend);
  const user = userEvent.setup();
  const result = render(<App backend={backend} />);
  if (options.locked !== true) {
    await screen.findByRole('heading', { name: 'Alle Einträge' });
  }
  return { backend, user, ...result };
}

/** Renders a component inside the providers a screen needs. */
export function renderWithBackend(
  node: ReactNode,
  backend: FakeBackend = new FakeBackend({ locked: false }),
  info: AppInfo = unlockedInfo,
): RenderResult & { backend: FakeBackend } {
  const result = render(
    <BackendProvider backend={backend} info={info}>
      <ToastProvider>{node}</ToastProvider>
    </BackendProvider>,
  );
  return { backend, ...result };
}

type User = ReturnType<typeof userEvent.setup>;

/** Types the PIN into the dialog a security key asks for it with. */
export async function enterPin(user: User, pin = FAKE_KEY_PIN): Promise<void> {
  const dialog = within(await screen.findByRole('dialog', { name: 'PIN deines Sicherheitsschlüssels' }));
  await user.type(dialog.getByLabelText('PIN'), pin);
  await user.click(dialog.getByRole('button', { name: 'Weiter' }));
}

/** Adds the connected key: its PIN, then its name ("" for none). */
export async function enrolKey(user: User, button = 'Schlüssel einrichten', name = ''): Promise<void> {
  await user.click(screen.getByRole('button', { name: button }));
  await enterPin(user);
  await nameKey(user, name);
}

/** Answers the question for the name of a key that was just added. */
export async function nameKey(user: User, name = ''): Promise<void> {
  const dialog = within(await screen.findByRole('dialog', { name: 'Wie soll der Schlüssel heißen?' }));
  if (name === '') {
    await user.click(dialog.getByRole('button', { name: 'Ohne Namen' }));
    return;
  }
  await user.clear(dialog.getByLabelText('Name'));
  await user.type(dialog.getByLabelText('Name'), name);
  await user.click(dialog.getByRole('button', { name: 'Speichern' }));
}

/** A promise that never settles (to observe loading states). */
export function pending<T>(): Promise<T> {
  return new Promise<T>(() => undefined);
}

export { vi };

/**
 * jsdom has no URL.createObjectURL/revokeObjectURL; installs recording stubs (blob:test/1, blob:test/2, …) until the
 * returned `restore` runs. Website icons (SiteIcon) need them.
 */
export function stubBlobUrls(): { created: Blob[]; revoked: string[]; live: () => string[]; restore: () => void } {
  const created: Blob[] = [];
  const revoked: string[] = [];
  const urls: string[] = [];
  Object.defineProperty(URL, 'createObjectURL', {
    configurable: true,
    value: (blob: Blob) => {
      created.push(blob);
      const url = `blob:test/${String(created.length)}`;
      urls.push(url);
      return url;
    },
  });
  Object.defineProperty(URL, 'revokeObjectURL', {
    configurable: true,
    value: (url: string) => {
      revoked.push(url);
    },
  });
  return {
    created,
    revoked,
    live: () => urls.filter((url) => !revoked.includes(url)),
    restore: () => {
      Reflect.deleteProperty(URL, 'createObjectURL');
      Reflect.deleteProperty(URL, 'revokeObjectURL');
    },
  };
}
