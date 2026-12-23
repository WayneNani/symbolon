/** The tags as the text of the editor's field. */
export function tagText(tags: readonly string[]): string {
  return tags.join(', ');
}

/**
 * The tags in the text, separated by commas. A stored tag may contain a comma itself (an import, another client): it
 * stays one tag as long as its text is still there as a whole. The Android app follows the same rule (parseTags).
 */
export function parseTags(text: string, stored: string[]): string[] {
  if (text === tagText(stored)) {
    return stored;
  }
  const whole = stored
    .filter((tag) => tag.includes(','))
    .sort((a, b) => b.length - a.length)
    .map((tag) => ({ tag, parts: split(tag) }));
  const tags: string[] = [];
  let rest = split(text);
  while (rest.length > 0) {
    const at = whole.findIndex(({ parts }) => parts.every((part, i) => part === rest[i]));
    const [found] = at < 0 ? [] : whole.splice(at, 1);
    const { tag, parts } = found ?? { tag: rest[0], parts: [''] };
    if (tag) {
      tags.push(tag);
    }
    rest = rest.slice(parts.length);
  }
  return tags;
}

function split(text: string): string[] {
  return text.split(',').map((part) => part.trim());
}
