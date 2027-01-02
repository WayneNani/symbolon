import { screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { samplePng } from '../backend/fake-icons';
import type { ItemSummary } from '../backend/types';
import { expectAccessible, renderWithBackend, stubBlobUrls } from '../test/helpers';
import { ItemList, type ItemListProps } from './ItemList';

let blobs: ReturnType<typeof stubBlobUrls>;

beforeEach(() => {
  blobs = stubBlobUrls();
});

afterEach(() => {
  blobs.restore();
});

const summary = (id: string, title: string): ItemSummary => ({
  id,
  vaultId: 'private',
  type: 'login',
  title,
  subtitle: `${id}.example.org`,
  favorite: false,
  badges: [],
  copyFieldId: null,
});

const props = (icons?: Record<string, string>): ItemListProps => ({
  heading: 'Alle Einträge',
  items: { status: 'ok', data: [summary('forgejo', 'Forgejo'), summary('bank', 'Bank')] },
  searchText: '',
  filter: 'all',
  selectedId: null,
  canCreate: true,
  onFilter: () => undefined,
  onSelect: () => undefined,
  onNew: () => undefined,
  onRetry: () => undefined,
  selection: {
    picked: null,
    shown: 2,
    dropped: 0,
    start: () => undefined,
    end: () => undefined,
    all: () => undefined,
    none: () => undefined,
    toggle: () => undefined,
  },
  ...(icons === undefined ? {} : { icons }),
});

describe('ItemList', () => {
  it('shows website icons where it has them and letter avatars elsewhere', async () => {
    renderWithBackend(<ItemList {...props({ forgejo: samplePng('git.example.org') })} />);
    const forgejo = screen.getByRole('button', { name: 'Forgejo forgejo.example.org' });
    expect(forgejo.querySelector('img')?.getAttribute('src')).toBe('blob:test/1');
    const bank = screen.getByRole('button', { name: 'Bank bank.example.org' });
    expect(bank.querySelector('img')).toBeNull();
    expect(within(bank).getByText('B')).toBeTruthy();
    await expectAccessible();
  });

  it('shows letter avatars without icons', () => {
    renderWithBackend(<ItemList {...props()} />);
    expect(document.querySelector('img')).toBeNull();
    expect(blobs.created).toEqual([]);
  });
});
