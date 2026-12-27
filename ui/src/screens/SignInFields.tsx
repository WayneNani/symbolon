import { useState } from 'react';
import { SIGN_IN_KINDS, type SignInKind, type SignInWay } from '../backend/types';
import { Icon } from '../components/icons';
import { Button } from '../components/ui/button';
import { Input, Select } from '../components/ui/input';
import { useI18n } from '../i18n';

/** The ways to sign in of a login in the editor (spec/04 IT-16): what it is and where it is. */
export function SignInFields({ ways, places, onChange }: { ways: SignInWay[]; places: readonly string[]; onChange: (ways: SignInWay[]) => void }) {
  const { t } = useI18n();
  /** The row whose place is being typed. */
  const [active, setActive] = useState<number | null>(null);
  const change = (index: number, part: Partial<SignInWay>) => {
    onChange(ways.map((way, i) => (i === index ? { ...way, ...part } : way)));
  };
  return (
    <fieldset className="m-0 grid gap-1.5 border-0 p-0">
      <legend className="mb-1 text-xs font-medium text-muted">{t('signin.title')}</legend>
      <p className="m-0 text-xs text-muted">{t('signin.editor.hint')}</p>
      {ways.map((way, index) => {
        const n = index + 1;
        // A new place of another row can be chosen here.
        const others = ways.filter((other) => other !== way && other.where !== '').map((other) => other.where);
        return (
          <div key={index} className="grid gap-1">
            <div className="flex items-center gap-1.5">
              <Select
                aria-label={t('signin.editor.kind', { n })}
                value={way.kind}
                onChange={(event) => {
                  change(index, { kind: event.target.value as SignInKind });
                }}
              >
                {SIGN_IN_KINDS.map((kind) => (
                  <option key={kind} value={kind}>
                    {t(`signin.kind.${kind}`)}
                  </option>
                ))}
              </Select>
              <PlaceField
                aria-label={t('signin.editor.where', { n })}
                places={[...new Set([...places, ...others])]}
                value={way.where}
                none={t('signin.editor.nowhere')}
                fresh={t('signin.editor.new')}
                typing={active === index}
                onTyping={(typing) => {
                  setActive(typing ? index : null);
                }}
                onChange={(where) => {
                  change(index, { where });
                }}
              />
              <Button
                size="icon"
                variant="ghost"
                aria-label={t('signin.editor.remove', { n })}
                onClick={() => {
                  setActive(null);
                  onChange(ways.filter((_, i) => i !== index));
                }}
              >
                <Icon name="trash" />
              </Button>
            </div>
          </div>
        );
      })}
      <div>
        <Button
          size="sm"
          onClick={() => {
            onChange([...ways, { kind: 'security-key', where: '' }]);
          }}
        >
          <Icon name="plus" className="size-3" />
          {t('signin.editor.add')}
        </Button>
      </div>
    </fieldset>
  );
}

/** The option for a name that is not in the list. No name is a space: they are trimmed. */
const NEW = ' ';

interface PlaceFieldProps {
  id?: string;
  'aria-label'?: string;
  places: readonly string[];
  value: string;
  /** The texts of the options for no place and for a new one. */
  none: string;
  fresh: string;
  typing: boolean;
  onTyping: (typing: boolean) => void;
  onChange: (value: string) => void;
}

/** A place among those in use, so that one key has one name everywhere, or a new one, which is typed. */
export function PlaceField({ places, value, none, fresh, typing, onTyping, onChange, ...name }: PlaceFieldProps) {
  const { t } = useI18n();
  const names = value === '' || places.includes(value) ? places : [...places, value];
  if (typing || places.length === 0) {
    return (
      <Input
        {...name}
        // autoFocus: the field replaces the list in which the user chose a new place
        autoFocus={typing}
        placeholder={t('signin.editor.placeholder')}
        value={value}
        autoComplete="off"
        spellCheck={false}
        onFocus={(event) => {
          event.target.select();
          onTyping(true);
        }}
        onBlur={() => {
          onTyping(false);
        }}
        onChange={(event) => {
          onChange(event.target.value);
        }}
      />
    );
  }
  return (
    <Select
      {...name}
      value={value}
      onChange={(event) => {
        if (event.target.value === NEW) {
          onTyping(true);
        } else {
          onChange(event.target.value);
        }
      }}
    >
      <option value="">{none}</option>
      {names.map((place) => (
        <option key={place} value={place}>
          {place}
        </option>
      ))}
      <option value={NEW}>{fresh}</option>
    </Select>
  );
}
