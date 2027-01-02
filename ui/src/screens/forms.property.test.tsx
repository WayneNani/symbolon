/** What a form hands to the backend, for any item and any text. */
import { cleanup, fireEvent, render } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { BackendProvider } from '../backend/context';
import { FakeBackend } from '../backend/fake';
import { ITEM_SCHEMAS } from '../backend/schema';
import { ITEM_TYPES, SIGN_IN_KINDS, type FieldView, type ItemDetail, type ItemDraft } from '../backend/types';
import { createI18n, de } from '../i18n';
import { findInDom, unlockedInfo } from '../test/helpers';
import { fc, scaled, text } from '../test/property';
import { ItemEditor } from './ItemEditor';
import { parseFields } from './LinksView';
import { lifetimeText } from './SshKeyPanel';

const trimmed = (max: number) => text(max).map((s) => s.trim());
const item: fc.Arbitrary<ItemDetail> = fc.constantFrom(...ITEM_TYPES.filter((t) => ITEM_SCHEMAS[t].creatable)).chain((type) => {
  const kinds = ITEM_SCHEMAS[type].kinds;
  const field = fc.record({ kind: fc.constantFrom(...(kinds.length > 0 ? kinds : (['text'] as const))), label: fc.option(trimmed(10)), concealed: fc.boolean(), value: text(20) });
  return fc.record({
    title: text(20).filter((s) => s.trim() !== ''),
    urls: fc.array(text(20), { maxLength: 3 }),
    tags: fc.array(fc.oneof(text(10), fc.constantFrom('a, b', ',', 'netz')), { maxLength: 4 }),
    notes: fc.option(fc.oneof(text(20), fc.constantFrom('  eingerückt', 'Zeile\r\n', ' \n'))),
    signIn: fc.array(fc.record({ kind: fc.constantFrom(...SIGN_IN_KINDS), where: text(10) }), { maxLength: type === 'login' ? 3 : 0 }),
    fields: fc.array(field, { maxLength: kinds.length > 0 ? 4 : 0 }),
  }).map((x) => ({
    id: 'item-1', vaultId: 'private', type, ...x,
    fields: x.fields.map((f, i): FieldView => ({ ...f, id: `f${String(i)}`, value: f.concealed ? null : f.value })),
    totp: type === 'totp' ? { issuer: null, account: null } : null, passkey: null, attachments: [], favorite: false,
    sharing: { kind: 'private' }, versions: 1, lastModified: { at: '2026-11-20T12:00:00Z', by: 'x', device: 'y' },
  }));
});

/** Opens the editor on the item, lets change work on it, saves, and returns the draft the backend got. */
async function save(detail: ItemDetail, change: (form: HTMLFormElement) => void): Promise<ItemDraft> {
  const backend = new FakeBackend({ locked: false });
  const update = vi.spyOn(backend, 'updateItem').mockResolvedValue(undefined);
  const saved = vi.fn();
  render(
    <BackendProvider backend={backend} info={unlockedInfo}>
      <ItemEditor mode={{ kind: 'edit', item: detail }} vaults={[]} tags={[]} places={[]} onClose={() => undefined} onSaved={saved} onUnread={() => undefined} />
    </BackendProvider>,
  );
  try {
    const form = document.querySelector('form')!;
    change(form);
    fireEvent.submit(form);
    await vi.waitFor(() => { expect(saved).toHaveBeenCalledWith(detail.id); }, { interval: 1 });
    expect(update).toHaveBeenCalledOnce();
    expect(update.mock.calls[0]![0]).toBe(detail.id);
    return update.mock.calls[0]![1];
  } finally {
    cleanup();
  }
}

describe('ItemEditor (properties)', () => {
  it('saves an item that was not changed as it was, without a value for concealed fields', async () => {
    await fc.assert(
      fc.asyncProperty(item, async (detail) => {
        expect(await save(detail, () => undefined)).toEqual({
          type: detail.type, title: detail.title, urls: detail.urls, tags: detail.tags, signIn: detail.signIn, notes: detail.notes ?? '', totpSecret: undefined, versions: detail.versions,
          fields: detail.fields.map((f) => ({ id: f.id, kind: f.kind, label: f.label, value: f.concealed ? undefined : f.value })),
        });
      }),
      scaled(0.4),
    );
  });

  it('puts every typed secret into its own field and never into an attribute or text', async () => {
    await fc.assert(
      fc.asyncProperty(item.filter((d) => d.fields.some((f) => f.concealed)), fc.nat(), async (detail, which) => {
        const concealed = detail.fields.filter((f) => f.concealed);
        const target = concealed[which % concealed.length]!;
        const draft = await save(detail, (form) => {
          const inputs = Array.from(form.querySelectorAll<HTMLInputElement>('input[type="password"], textarea'))
            .filter((e) => e.placeholder !== '' && !e.id.endsWith('totp'));
          const input = inputs[which % concealed.length]!;
          fireEvent.input(input, { target: { value: 'Geheim-#1' } });
          expect(findInDom('Geheim-#1')).toEqual({ text: false, attribute: false, formValue: true });
        });
        expect(draft.fields.map((f) => f.value)).toEqual(detail.fields.map((f) => (f.id === target.id ? 'Geheim-#1' : f.concealed ? undefined : f.value)));
      }),
      scaled(0.2),
    );
  });
});

describe('request fields (properties)', () => {
  it('come back from their spelling, one per line, with a star for concealed', () => {
    const name = trimmed(15).filter((s) => s !== '' && !s.includes('\n') && !s.endsWith('*'));
    const space = fc.constantFrom('', ' ', '\t', '\r');
    fc.assert(
      fc.property(fc.array(fc.tuple(fc.record({ name, concealed: fc.boolean() }), space, space, fc.constantFrom('\n', '\n\n', '\n * \n'))), (lines) => {
        const typed = lines.map(([f, before, after, end]) => `${before}${f.name}${f.concealed ? `${after}*` : ''}${after}${end}`).join('');
        expect(parseFields(typed)).toEqual(lines.map(([f]) => f));
      }),
      scaled(3),
    );
    fc.assert(fc.property(text(40), (s) => {
      for (const f of parseFields(s)) {
        expect(f.name.trim()).toBe(f.name);
        expect(f.name).not.toBe('');
      }
    }), scaled(3));
  });
});

describe('lifetimeText (properties)', () => {
  it('names exactly the minutes the agent gets', () => {
    const { t, tp } = createI18n(de);
    fc.assert(
      fc.property(fc.oneof(fc.nat(600), fc.nat(48).map((h) => h * 60)), (minutes) => {
        const m = /^(\d+) (Minuten|Stunden?)$/.exec(lifetimeText(minutes, t, tp));
        expect(m === null ? 0 : Number(m[1]) * (m[2] === 'Minuten' ? 1 : 60)).toBe(minutes);
        expect(m === null).toBe(minutes === 0);
      }),
    );
  });
});
