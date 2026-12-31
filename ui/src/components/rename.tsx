import { useState } from 'react';
import { useI18n } from '../i18n';
import { FormDialog, TextField } from './formdialog';

/** Asks for the name of a device or security key; `added`: of a key that was just added and may stay without one. */
export function RenameDialog({
  name: old,
  hint,
  added = false,
  rename,
  onClose,
}: {
  name: string;
  hint: string;
  added?: boolean;
  rename: (name: string) => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const [name, setName] = useState(old);
  return (
    <FormDialog
      title={t(added ? 'rename.added' : 'rename.title')}
      description={hint}
      submit={t('rename.save')}
      {...(added && { cancel: t('rename.skip') })}
      ready={name.trim() !== ''}
      send={() => rename(name).then(onClose)}
      explain={(code) => (code === 'invalid' ? t('rename.invalid') : null)}
      onClose={onClose}
    >
      <TextField label={t('rename.name')} value={name} onChange={setName} />
    </FormDialog>
  );
}
