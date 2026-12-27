import { useId } from 'react';
import { SSH_KINDS, type SshKind } from '../backend/ssh-types';
import { Choice, TextField } from '../components/formdialog';
import { Label, Select } from '../components/ui/input';
import { useI18n } from '../i18n';

/** A key the app makes. */
export interface NewSshKey {
  kind: SshKind;
  comment: string;
}

export const NEW_SSH_KEY: NewSshKey = { kind: SSH_KINDS[0] as SshKind, comment: '' };

/** The first choice for a new ssh-key item: a key the app makes, or null for one the user pastes. */
export function SshKeyFields({ value, onChange }: { value: NewSshKey | null; onChange: (value: NewSshKey | null) => void }) {
  const { t } = useI18n();
  const id = useId();
  return (
    <>
      <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
        <legend className="mb-1 text-xs font-medium text-muted">{t('ssh.new.mode')}</legend>
        <Choice
          name={id}
          checked={value !== null}
          title={t('ssh.new.generate')}
          hint={t('ssh.new.generate.hint')}
          onChoose={() => {
            onChange(NEW_SSH_KEY);
          }}
        />
        <Choice
          name={id}
          checked={value === null}
          title={t('ssh.new.paste')}
          hint={t('ssh.new.paste.hint')}
          onChoose={() => {
            onChange(null);
          }}
        />
      </fieldset>
      {value !== null && (
        <>
          <div className="grid gap-1">
            <Label htmlFor={`${id}-kind`}>{t('ssh.new.kind')}</Label>
            <Select
              id={`${id}-kind`}
              value={value.kind}
              onChange={(event) => {
                onChange({ ...value, kind: event.target.value as SshKind });
              }}
            >
              {SSH_KINDS.map((kind) => (
                <option key={kind} value={kind}>
                  {t(`ssh.new.kind.${kind}`)}
                </option>
              ))}
            </Select>
          </div>
          <TextField
            label={t('ssh.new.comment')}
            value={value.comment}
            onChange={(comment) => {
              onChange({ ...value, comment });
            }}
          />
        </>
      )}
    </>
  );
}
