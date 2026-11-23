/**
 * Joins class names, skipping falsy values. Replaces shadcn/ui's clsx + tailwind-merge: our components never pass
 * conflicting utilities, so merging is not needed and two dependencies less.
 */
export function cn(...classes: (string | false | null | undefined)[]): string {
  return classes.filter(Boolean).join(' ');
}
