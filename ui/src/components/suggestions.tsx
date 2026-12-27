import { useI18n, type MessageKey } from '../i18n';

/** Names that are in use already, as buttons under the input that takes one of them. */
export function Suggestions({ label, names, onPick }: { label: MessageKey; names: readonly string[]; onPick: (name: string) => void }) {
  const { t } = useI18n();
  if (names.length === 0) {
    return null;
  }
  return (
    <ul aria-label={t(label)} className="m-0 flex list-none flex-wrap gap-1 p-0">
      {names.map((name) => (
        <li key={name}>
          <button
            type="button"
            className="rounded-full border border-line bg-side px-2 py-0.5 text-xs text-muted hover:bg-panel"
            onClick={() => {
              onPick(name);
            }}
          >
            {name}
          </button>
        </li>
      ))}
    </ul>
  );
}
