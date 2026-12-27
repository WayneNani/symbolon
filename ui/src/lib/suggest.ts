const MAX = 6;

/** Whether two names are the same place of ways to sign in (spec/04 IT-16): the case does not count. */
export function samePlace(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

/** The names that contain what was typed, without that name itself, the first MAX. */
export function suggest(names: readonly string[], typed: string): string[] {
  const text = typed.trim().toLocaleLowerCase('de');
  return names.filter((name) => name !== typed.trim() && name.toLocaleLowerCase('de').includes(text)).slice(0, MAX);
}

/**
 * The tags to suggest for the text of the editor's field: those that contain its last part and are not in it. A tag with a
 * comma is not suggested, because the field would take it for two.
 */
export function suggestTags(names: readonly string[], text: string): string[] {
  const parts = text.split(',').map((part) => part.trim());
  const typed = parts.pop() as string;
  return suggest(
    names.filter((name) => !name.includes(',') && !parts.includes(name)),
    typed,
  );
}

/** The text with its last part replaced by the tag, ready for the next one. */
export function pickTag(text: string, tag: string): string {
  const before = text.split(',').slice(0, -1).map((part) => part.trim());
  return [...before, tag, ''].join(', ');
}
