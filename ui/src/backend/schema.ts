import type { FieldKind, ItemType } from './types';

/** What the editor offers per item type; mirrors typeSpecs in core/items/plain.go. */
export interface ItemSchema {
  /** Allowed field kinds. */
  kinds: readonly FieldKind[];
  /** Fields a new item starts with. */
  defaults: readonly FieldKind[];
  urls: boolean;
  totp: 'none' | 'optional' | 'required';
  /** False for types the UI cannot create yet (files need attachments, AP 2.6). */
  creatable: boolean;
}

const common: readonly FieldKind[] = ['text', 'hidden', 'email', 'phone', 'date'];

export const ITEM_SCHEMAS: Readonly<Record<ItemType, ItemSchema>> = {
  login: {
    kinds: ['username', 'password', 'pin', ...common],
    defaults: ['username', 'password'],
    urls: true,
    totp: 'optional',
    creatable: true,
  },
  note: { kinds: common, defaults: [], urls: false, totp: 'none', creatable: true },
  totp: { kinds: [], defaults: [], urls: true, totp: 'required', creatable: true },
  card: {
    kinds: ['card-holder', 'card-number', 'card-expiry', 'card-cvv', 'pin', ...common],
    defaults: ['card-holder', 'card-number', 'card-expiry', 'card-cvv'],
    urls: false,
    totp: 'none',
    creatable: true,
  },
  identity: {
    kinds: ['given-name', 'family-name', 'address', 'company', 'username', ...common],
    defaults: ['given-name', 'family-name', 'email', 'phone', 'address'],
    urls: false,
    totp: 'none',
    creatable: true,
  },
  'ssh-key': {
    kinds: ['ssh-private-key', 'ssh-public-key', 'passphrase', ...common],
    defaults: ['ssh-public-key', 'ssh-private-key', 'passphrase'],
    urls: false,
    totp: 'none',
    creatable: true,
  },
  'api-key': {
    kinds: ['api-key', 'api-secret', 'username', ...common],
    defaults: ['api-key', 'api-secret'],
    urls: true,
    totp: 'none',
    creatable: true,
  },
  file: { kinds: [], defaults: [], urls: false, totp: 'none', creatable: false },
};

const concealedKinds: ReadonlySet<FieldKind> = new Set<FieldKind>([
  'hidden',
  'password',
  'pin',
  'card-number',
  'card-cvv',
  'ssh-private-key',
  'passphrase',
  'api-key',
  'api-secret',
]);

/** Kinds whose values are concealed by default. The backend decides per field; this is the default policy. */
export function isConcealedKind(kind: FieldKind): boolean {
  return concealedKinds.has(kind);
}

const multilineKinds: ReadonlySet<FieldKind> = new Set<FieldKind>(['ssh-private-key', 'ssh-public-key', 'address']);

/** Kinds edited in a multi-line text area. */
export function isMultilineKind(kind: FieldKind): boolean {
  return multilineKinds.has(kind);
}
