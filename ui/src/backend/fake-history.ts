// Versions and diffs of the FakeBackend. A snapshot holds the whole plaintext of a version, secret values included;
// snapshots never leave the fake. The diff follows spec 04 HI-6 (items.Diff) closely enough for tests and the preview.
import { isConcealedKind } from './schema';
import { OPAQUE_PATHS, type AttachmentView, type DiffKind, type DiffPath, type FieldKind, type ItemType, type SignInKind, type SignInWay, type VersionChange } from './types';

export interface SnapshotField {
  kind: FieldKind;
  label: string | null;
  value: string;
}

/** The plaintext of one version as the fake keeps it (with secret values). */
export interface Snapshot {
  type: ItemType | null;
  title: string;
  urls: string[];
  fields: SnapshotField[];
  notes: string | null;
  tags: string[];
  signIn: SignInWay[];
  /** TOTP secret or null. */
  totp: string | null;
  /** Relying party of the stored passkey or null. */
  passkey: string | null;
  attachments: AttachmentView[];
  trashed: boolean;
}

export interface FakeVersion {
  rev: number;
  by: string;
  change: VersionChange;
  snapshot: Snapshot;
}

/** A diff entry with its values, secret or not. The fake masks secret values before they leave it. */
export interface FullDiffEntry {
  id: string;
  path: DiffPath;
  fieldKind: FieldKind | SignInKind | null;
  label: string | null;
  kind: DiffKind;
  secret: boolean;
  old: string | null;
  new: string | null;
}

/** Secret paths besides concealed fields (HI-6). */
const SECRET_PATHS: ReadonlySet<DiffPath> = new Set<DiffPath>(['notes', ...OPAQUE_PATHS]);

/** Paths that only report the kind of change, without values. */
const VALUELESS_PATHS: ReadonlySet<DiffPath> = new Set<DiffPath>([...OPAQUE_PATHS, 'trashed']);

/** Computes the changes from `a` to `b`. Entry ids are stable for the same pair of snapshots. */
export function diffSnapshots(a: Snapshot, b: Snapshot): FullDiffEntry[] {
  const entries: FullDiffEntry[] = [];
  const add = (path: DiffPath, old: string | null, next: string | null, field?: SnapshotField, way?: SignInKind) => {
    if (old === next) {
      return;
    }
    const kind: DiffKind = old === null ? 'added' : next === null ? 'removed' : 'changed';
    entries.push({
      id: `${path}-${entries.length}`,
      path,
      fieldKind: field?.kind ?? way ?? null,
      label: field?.label ?? null,
      kind,
      secret: field === undefined ? SECRET_PATHS.has(path) : isConcealedKind(field.kind),
      old: VALUELESS_PATHS.has(path) ? null : old,
      new: VALUELESS_PATHS.has(path) ? null : next,
    });
  };

  add('type', a.type, b.type);
  add('title', a.title, b.title);
  diffSets(a.urls, b.urls, (old, next) => {
    add('url', old, next);
  });
  diffFields(a.fields, b.fields, (old, next, field) => {
    add('field', old, next, field);
  });
  add('notes', a.notes, b.notes);
  hiddenChange(a.totp, b.totp, (old, next) => {
    add('totp', old, next);
  });
  hiddenChange(a.passkey, b.passkey, (old, next) => {
    add('passkey', old, next);
  });
  const same = (x: SignInWay) => (y: SignInWay) => x.kind === y.kind && x.where === y.where;
  for (const way of a.signIn.filter((w) => !b.signIn.some(same(w)))) {
    add('signin', way.where, null, undefined, way.kind);
  }
  for (const way of b.signIn.filter((w) => !a.signIn.some(same(w)))) {
    add('signin', null, way.where, undefined, way.kind);
  }
  diffSets(a.tags, b.tags, (old, next) => {
    add('tag', old, next);
  });
  const before = new Map(a.attachments.map((file) => [file.id, file.name]));
  const after = new Map(b.attachments.map((file) => [file.id, file.name]));
  for (const id of new Set([...before.keys(), ...after.keys()])) {
    add('attachment', before.get(id) ?? null, after.get(id) ?? null);
  }
  add('trashed', a.trashed ? 'trashed' : null, b.trashed ? 'trashed' : null);
  return entries;
}

/** The distinct paths changed from `a` to `b`, in diff order. */
export function changedPaths(a: Snapshot, b: Snapshot): DiffPath[] {
  return [...new Set(diffSnapshots(a, b).map((entry) => entry.path))];
}

function diffSets(a: string[], b: string[], report: (old: string | null, next: string | null) => void): void {
  for (const value of a.filter((v) => !b.includes(v))) {
    report(value, null);
  }
  for (const value of b.filter((v) => !a.includes(v))) {
    report(null, value);
  }
}

/** TOTP and passkey: the kind of change is reported with placeholder values so that `add` sees a difference (they are
 * dropped by `add`). */
function hiddenChange(a: string | null, b: string | null, report: (old: string | null, next: string | null) => void): void {
  if (a !== b) {
    report(a === null ? null : 'old', b === null ? null : 'new');
  }
}

/** Fields match by kind, label and occurrence (the n-th field with the same kind and label). */
function diffFields(
  a: SnapshotField[],
  b: SnapshotField[],
  report: (old: string | null, next: string | null, field: SnapshotField) => void,
): void {
  const before = keyed(a);
  const after = keyed(b);
  for (const [key, field] of after) {
    report(before.get(key)?.value ?? null, field.value, field);
  }
  for (const [key, field] of before) {
    if (!after.has(key)) {
      report(field.value, null, field);
    }
  }
}

function keyed(fields: SnapshotField[]): Map<string, SnapshotField> {
  const seen = new Map<string, number>();
  const result = new Map<string, SnapshotField>();
  for (const field of fields) {
    const base = `${field.kind}\u0000${field.label ?? ''}`;
    const occurrence = seen.get(base) ?? 0;
    seen.set(base, occurrence + 1);
    result.set(`${base}\u0000${String(occurrence)}`, field);
  }
  return result;
}
