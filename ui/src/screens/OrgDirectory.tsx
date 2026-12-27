import { useId, useState } from 'react';
import type { DirectorySuggestion } from '../backend/family-types';
import type { AdminBackend } from '../backend/types';
import { Choice, FormDialog, TextField } from '../components/formdialog';
import { Button } from '../components/ui/button';
import { Label, Textarea } from '../components/ui/input';
import { useI18n } from '../i18n';

const EMPTY = { names: '', url: '', group: '', token: '' };

/** Asks for the directory to compare the members with (spec/24 DS-1): a pasted list or a SCIM service. */
export function DirectoryDialog({ admin, orgId, onClose, onCompared }: {
  admin: AdminBackend;
  orgId: string;
  onClose: () => void;
  onCompared: (suggestions: DirectorySuggestion[]) => void;
}) {
  const { t } = useI18n();
  const id = useId();
  const [scim, setScim] = useState(false);
  const [source, setSource] = useState(EMPTY);
  const set = (key: keyof typeof EMPTY) => (value: string) => {
    setSource({ ...source, [key]: value });
  };
  const given = (scim ? [source.url, source.group, source.token] : [source.names]).every((v) => v.trim() !== '');
  return (
    <FormDialog
      title={t('family.directory')}
      description={t('family.directory.body')}
      submit={t('family.directory.submit')}
      ready={given}
      send={() => admin.compareDirectory(orgId, scim ? { ...source, names: '' } : { ...EMPTY, names: source.names }).then(onCompared)}
      explain={(code) => {
        switch (code) {
          case 'invalid':
            return t('family.directory.invalid');
          case 'not-found':
            return t('family.directory.group.missing');
          default:
            return null;
        }
      }}
      onClose={onClose}
    >
      <Choice
        name={id}
        checked={!scim}
        title={t('family.directory.list')}
        hint={t('family.directory.list.hint')}
        onChoose={() => {
          setScim(false);
        }}
      />
      <Choice
        name={id}
        checked={scim}
        title={t('family.directory.scim')}
        hint={t('family.directory.scim.hint')}
        onChoose={() => {
          setScim(true);
        }}
      />
      {scim ? (
        <>
          <TextField label={t('family.directory.url')} value={source.url} onChange={set('url')} />
          <TextField label={t('family.directory.group')} value={source.group} onChange={set('group')} />
          <TextField label={t('family.directory.token')} value={source.token} onChange={set('token')} type="password" />
        </>
      ) : (
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-names`}>{t('family.directory.names')}</Label>
          <Textarea
            id={`${id}-names`}
            rows={6}
            spellCheck={false}
            value={source.names}
            onChange={(event) => {
              set('names')(event.target.value);
            }}
          />
        </div>
      )}
    </FormDialog>
  );
}

/** The differences between the directory and the members, each with the step that settles it. */
export function Suggestions({ suggestions, onInvite, onAdmit, onRemove }: {
  suggestions: DirectorySuggestion[];
  onInvite: () => void;
  onAdmit: (accountId: string) => void;
  onRemove: (accountId: string) => void;
}) {
  const { t } = useI18n();
  if (suggestions.length === 0) {
    return <p className="m-0 text-muted">{t('family.directory.same')}</p>;
  }
  const actions = {
    invite: { label: t('family.invite'), run: onInvite },
    admit: { label: t('family.admit'), run: onAdmit },
    offboard: { label: t('family.remove'), run: onRemove },
  };
  return (
    <ul className="m-0 list-none p-0">
      {suggestions.map((s) => {
        const action = s.kind === 'no-account' ? null : actions[s.kind];
        return (
          <li key={`${s.kind}-${s.name}`} className="flex flex-wrap items-center gap-2 border-t border-line py-2 first:border-t-0">
            <span className="min-w-0 flex-1">{t(`family.directory.${s.kind}`, { name: s.name })}</span>
            {action !== null && (
              <Button
                size="sm"
                aria-label={`${s.name}: ${action.label}`}
                onClick={() => {
                  action.run(s.accountId);
                }}
              >
                {action.label}
              </Button>
            )}
          </li>
        );
      })}
    </ul>
  );
}
