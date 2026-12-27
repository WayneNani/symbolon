import { useId, useRef, useState, type SyntheticEvent } from 'react';
import { useBackend } from '../backend/context';
import type { SshAgentBackend } from '../backend/ssh-types';
import { ITEM_SCHEMAS, isConcealedKind, isMultilineKind } from '../backend/schema';
import {
  ITEM_TYPES,
  errorCode,
  type BackendErrorCode,
  type DraftField,
  type FieldKind,
  type ItemDetail,
  type ItemDraft,
  type ItemType,
  type VaultSummary,
} from '../backend/types';
import { Icon } from '../components/icons';
import { Suggestions } from '../components/suggestions';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { Input, Label, Select, Textarea } from '../components/ui/input';
import { useI18n, type MessageKey } from '../i18n';
import { cn } from '../lib/cn';
import { pickTag, suggestTags } from '../lib/suggest';
import { parseTags, tagText } from '../lib/tags';
import { NEW_SSH_KEY, SshKeyFields, type NewSshKey } from './SshKeyFields';
import { SignInFields } from './SignInFields';

export type EditorMode = { kind: 'create'; vaultId: string | null } | { kind: 'edit'; item: ItemDetail };

export interface ItemEditorProps {
  mode: EditorMode | null;
  vaults: VaultSummary[];
  /** The tags in use, the most used first. */
  tags: readonly string[];
  /** The places of the ways to sign in, by name. */
  places: readonly string[];
  onClose: () => void;
  onSaved: (itemId: string) => void;
  /** The change is saved, but not read back yet ("saved-unread"): there is nothing to show or to save again. */
  onUnread: () => void;
}

/** Create or edit an item. Concealed values are never loaded into the editor: an empty input keeps the stored value. */
export function ItemEditor({ mode, onClose, ...props }: ItemEditorProps) {
  const { t } = useI18n();
  const title = mode?.kind === 'edit' ? t('editor.editTitle', { title: mode.item.title }) : t('editor.createTitle');
  return (
    <Dialog open={mode !== null} onOpenChange={onClose}>
      {mode !== null && (
        <DialogContent title={title} description={t('editor.description')}>
          <EditorForm mode={mode} {...props} />
        </DialogContent>
      )}
    </Dialog>
  );
}

interface FieldState {
  key: number;
  id: string | null;
  kind: FieldKind;
  label: string | null;
  concealed: boolean;
  existing: boolean;
  /** Only for fields that are not concealed; concealed values live in uncontrolled inputs. */
  value: string;
}

const inputTypes: Partial<Record<FieldKind, string>> = { email: 'email', phone: 'tel' };

/** An element whose value the editor reads on submit (concealed inputs are uncontrolled). */
interface ValueElement {
  value: string;
}

function initialFields(mode: EditorMode, type: ItemType): FieldState[] {
  if (mode.kind === 'edit') {
    return mode.item.fields.map((field, key) => ({
      key,
      id: field.id,
      kind: field.kind,
      label: field.label,
      concealed: field.concealed,
      existing: true,
      value: field.value ?? '',
    }));
  }
  return defaultFields(type, 0);
}

function defaultFields(type: ItemType, firstKey: number): FieldState[] {
  return ITEM_SCHEMAS[type].defaults.map((kind, index) => newField(kind, firstKey + index));
}

function newField(kind: FieldKind, key: number): FieldState {
  return { key, id: null, kind, label: null, concealed: isConcealedKind(kind), existing: false, value: '' };
}

function EditorForm({ mode, vaults, tags: tagNames, places, onSaved, onUnread }: Omit<ItemEditorProps, 'mode' | 'onClose'> & { mode: EditorMode }) {
  const { t } = useI18n();
  const backend = useBackend();
  const id = useId();
  const editing = mode.kind === 'edit' ? mode.item : null;
  const writable = vaults.filter((vault) => vault.writable);
  const preferred = writable.find((vault) => mode.kind === 'create' && vault.id === mode.vaultId) ?? writable[0];

  const [type, setType] = useState<ItemType>(editing === null ? 'login' : (editing.type as ItemType));
  const [vaultId, setVaultId] = useState(preferred?.id ?? '');
  // A chosen vault that became read-only stays in the list: the input never goes silently into another one.
  const choices = vaults.filter((vault) => vault.writable || vault.id === vaultId);
  const [title, setTitle] = useState(editing?.title ?? '');
  const storedUrls = editing?.urls.join('\n') ?? '';
  const [urls, setUrls] = useState(storedUrls);
  const [notes, setNotes] = useState(editing?.notes ?? '');
  const storedTags = editing?.tags ?? [];
  const [tags, setTags] = useState(tagText(storedTags));
  const [signIn, setSignIn] = useState(editing?.signIn ?? []);
  const [fields, setFields] = useState(() => initialFields(mode, type));
  const [nextKey, setNextKey] = useState(100);
  const [shown, setShown] = useState<ReadonlySet<number>>(() => new Set());
  const [problem, setProblem] = useState<MessageKey | null>(null);
  const [failure, setFailure] = useState<BackendErrorCode | null>(null);
  /** The vault takes no changes from this account any more: offer the personal one. */
  const [lost, setLost] = useState(false);
  const [saving, setSaving] = useState(false);
  const [newKey, setNewKey] = useState<NewSshKey | null>(NEW_SSH_KEY);
  const secretInputs = useRef(new Map<number, ValueElement>());
  const totpInput = useRef<HTMLInputElement>(null);

  const schema = ITEM_SCHEMAS[type];
  const { ssh } = backend;
  const offersKey = editing === null && type === 'ssh-key' && ssh !== undefined;
  const generated = offersKey ? newKey : null;
  const [addKind, setAddKind] = useState<FieldKind | ''>('');
  const kindToAdd = addKind === '' ? schema.kinds[0] : addKind;
  const storedTotp = (editing?.totp ?? null) !== null;

  const changeType = (next: ItemType) => {
    setType(next);
    setFields(defaultFields(next, nextKey));
    setNextKey(nextKey + 10);
    setAddKind('');
  };

  const updateField = (key: number, value: string) => {
    setFields(fields.map((field) => (field.key === key ? { ...field, value } : field)));
  };

  const toggleShown = (key: number) => {
    const next = new Set(shown);
    if (!next.delete(key)) {
      next.add(key);
    }
    setShown(next);
  };

  const generate = (key: number) => {
    backend.generatePassword().then(
      (password) => {
        (secretInputs.current.get(key) as ValueElement).value = password;
      },
      (error: unknown) => {
        setFailure(errorCode(error));
      },
    );
  };

  const secretValue = (field: FieldState): string | undefined => {
    const value = (secretInputs.current.get(field.key) as ValueElement).value;
    return value === '' && field.existing ? undefined : value;
  };

  /** The input as a draft; null if something is missing (shown as `problem`). */
  const readDraft = (): ItemDraft | null => {
    if (title.trim() === '') {
      setProblem('editor.titleRequired');
      return null;
    }
    const totpValue = totpInput.current?.value ?? '';
    const totpSecret = totpValue === '' ? undefined : totpValue;
    const totpMissing = schema.totp === 'required' && totpSecret === undefined;
    if (totpMissing && !storedTotp) {
      setProblem('editor.totpRequired');
      return null;
    }
    setProblem(null);
    const draftFields: DraftField[] = (generated === null ? fields : []).map((field) => ({
      id: field.id,
      kind: field.kind,
      label: field.label,
      value: field.concealed ? secretValue(field) : field.value,
    }));
    // What was not edited stays as it is, also where typed text would be trimmed or split: notes may begin with an
    // indented line, an imported tag may contain a comma (parseTags).
    return {
      type,
      title: title === editing?.title ? title : title.trim(),
      urls: editing !== null && urls === storedUrls ? editing.urls : schema.urls ? splitLines(urls) : [],
      fields: draftFields,
      notes: notes === editing?.notes ? notes : notes.trim(),
      tags: parseTags(tags, storedTags),
      signIn: type === 'login' ? signIn : [],
      totpSecret,
    };
  };

  const save = (write: (draft: ItemDraft) => Promise<string>) => {
    setFailure(null);
    const draft = readDraft();
    if (draft === null) {
      return;
    }
    setSaving(true);
    write(draft).then(onSaved, (error: unknown) => {
      const code = errorCode(error);
      if (code === 'saved-unread') {
        onUnread();
        return;
      }
      setSaving(false);
      setFailure(code);
      setLost((code === 'write-lost' && generated === null) || (lost && code !== 'no-copies'));
    });
  };

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    if (generated !== null) {
      save((draft) => (ssh as SshAgentBackend).generateKey(vaultId, draft.title, generated.comment, generated.kind));
      return;
    }
    save((draft) => (editing === null ? backend.createItem(vaultId, draft) : backend.updateItem(editing.id, draft).then(() => editing.id)));
  };

  /** Only on the user's explicit choice (05 RV-9): the item leaves the group of the shared vault. */
  const saveToPersonal = () => {
    save((draft) => backend.saveToPersonal(editing?.id ?? null, draft));
  };

  const titleProblem = problem === 'editor.titleRequired';
  const totpProblem = problem === 'editor.totpRequired';

  return (
    <form onSubmit={submit} noValidate className="flex min-h-0 flex-col">
      <div className="flex min-h-0 flex-col gap-3 overflow-y-auto px-[18px] py-3.5">
        {editing === null && (
          <fieldset className="m-0 flex flex-wrap gap-1.5 border-0 p-0">
            <legend className="mb-1 text-xs font-medium text-muted">{t('editor.type')}</legend>
            {ITEM_TYPES.filter((candidate) => ITEM_SCHEMAS[candidate].creatable).map((candidate) => (
              <label
                key={candidate}
                className={cn(
                  'cursor-pointer rounded-full border px-2.5 py-0.5 text-xs has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-accent',
                  candidate === type ? 'border-transparent bg-accent-soft font-semibold text-accent' : 'border-line bg-side text-muted',
                )}
              >
                <input
                  type="radio"
                  name={`${id}-type`}
                  value={candidate}
                  checked={candidate === type}
                  onChange={() => {
                    changeType(candidate);
                  }}
                  className="sr-only"
                />
                {t(`type.${candidate}`)}
              </label>
            ))}
          </fieldset>
        )}

        {editing === null && (
          <div className="grid gap-1">
            <Label htmlFor={`${id}-vault`}>{t('editor.vault')}</Label>
            {writable.length === 0 ? (
              <p id={`${id}-vault`} className="m-0 text-sm text-bad">
                {t('editor.noVault')}
              </p>
            ) : (
              <Select
                id={`${id}-vault`}
                value={vaultId}
                onChange={(event) => {
                  setVaultId(event.target.value);
                }}
              >
                {choices.map((vault) => (
                  <option key={vault.id} value={vault.id}>
                    {vault.name}
                  </option>
                ))}
              </Select>
            )}
          </div>
        )}

        <div className="grid gap-1">
          <Label htmlFor={`${id}-title`}>{t('editor.title')}</Label>
          <Input
            id={`${id}-title`}
            value={title}
            maxLength={1024}
            aria-invalid={titleProblem}
            aria-describedby={titleProblem ? `${id}-problem` : undefined}
            onChange={(event) => {
              setTitle(event.target.value);
            }}
          />
          {titleProblem && <Problem id={`${id}-problem`} message={t('editor.titleRequired')} />}
        </div>

        {offersKey && <SshKeyFields value={newKey} onChange={setNewKey} />}
        {generated === null && (
          <>
            {fields.map((field) => {
              const label = field.label ?? t(`kind.${field.kind}`);
              const inputId = `${id}-f${field.key}`;
              const visible = shown.has(field.key);
              return (
                <div key={field.key} className="grid gap-1">
                  <Label htmlFor={inputId}>{label}</Label>
                  <div className="flex items-start gap-1.5">
                    {field.concealed ? (
                      <SecretInput
                        id={inputId}
                        multiline={isMultilineKind(field.kind)}
                        visible={visible}
                        placeholder={field.existing ? t('editor.keep') : ''}
                        register={(element) => {
                          secretInputs.current.set(field.key, element as ValueElement);
                          return () => {
                            secretInputs.current.delete(field.key);
                          };
                        }}
                      />
                    ) : isMultilineKind(field.kind) ? (
                      <Textarea
                        id={inputId}
                        value={field.value}
                        onChange={(event) => {
                          updateField(field.key, event.target.value);
                        }}
                      />
                    ) : (
                      <Input
                        id={inputId}
                        type={inputTypes[field.kind] ?? 'text'}
                        value={field.value}
                        onChange={(event) => {
                          updateField(field.key, event.target.value);
                        }}
                      />
                    )}
                    {field.concealed && (
                      <Button
                        size="sm"
                        className="mt-1"
                        aria-pressed={visible}
                        aria-label={visible ? t('detail.hideLabel', { label }) : t('detail.showLabel', { label })}
                        onClick={() => {
                          toggleShown(field.key);
                        }}
                      >
                        {visible ? t('detail.hide') : t('detail.show')}
                      </Button>
                    )}
                    {field.kind === 'password' && (
                      <Button
                        size="sm"
                        className="mt-1"
                        aria-label={t('editor.generateLabel', { label })}
                        onClick={() => {
                          generate(field.key);
                        }}
                      >
                        {t('editor.generate')}
                      </Button>
                    )}
                    <Button
                      size="icon"
                      variant="ghost"
                      aria-label={t('editor.removeLabel', { label })}
                      onClick={() => {
                        setFields(fields.filter((other) => other.key !== field.key));
                      }}
                    >
                      <Icon name="trash" />
                    </Button>
                  </div>
                </div>
              );
            })}

            {kindToAdd !== undefined && (
              <div className="flex items-end gap-1.5">
                <div className="grid flex-1 gap-1">
                  <Label htmlFor={`${id}-add`}>{t('editor.addKind')}</Label>
                  <Select
                    id={`${id}-add`}
                    value={kindToAdd}
                    onChange={(event) => {
                      setAddKind(event.target.value as FieldKind);
                    }}
                  >
                    {schema.kinds.map((kind) => (
                      <option key={kind} value={kind}>
                        {t(`kind.${kind}`)}
                      </option>
                    ))}
                  </Select>
                </div>
                <Button
                  onClick={() => {
                    setFields([...fields, newField(kindToAdd, nextKey)]);
                    setNextKey(nextKey + 1);
                  }}
                >
                  <Icon name="plus" />
                  {t('editor.addField')}
                </Button>
              </div>
            )}

            {schema.totp !== 'none' && (
              <div className="grid gap-1">
                <Label htmlFor={`${id}-totp`}>{t('editor.totp')}</Label>
                <Input
                  id={`${id}-totp`}
                  ref={totpInput}
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={storedTotp ? t('editor.keep') : ''}
                  aria-invalid={totpProblem}
                  aria-describedby={totpProblem ? `${id}-problem` : undefined}
                />
                {totpProblem && <Problem id={`${id}-problem`} message={t('editor.totpRequired')} />}
              </div>
            )}

            {type === 'login' && (
              <SignInFields ways={signIn} places={places} onChange={setSignIn} />
            )}

            {schema.urls && (
              <div className="grid gap-1">
                <Label htmlFor={`${id}-urls`}>{t('editor.url')}</Label>
                <Textarea
                  id={`${id}-urls`}
                  value={urls}
                  spellCheck={false}
                  onChange={(event) => {
                    setUrls(event.target.value);
                  }}
                />
              </div>
            )}

            <div className="grid gap-1">
              <Label htmlFor={`${id}-notes`}>{t('editor.notes')}</Label>
              <Textarea
                id={`${id}-notes`}
                value={notes}
                onChange={(event) => {
                  setNotes(event.target.value);
                }}
              />
            </div>

            <div className="grid gap-1">
              <Label htmlFor={`${id}-tags`}>{t('editor.tags')}</Label>
              <Input
                id={`${id}-tags`}
                value={tags}
                onChange={(event) => {
                  setTags(event.target.value);
                }}
              />
              <Suggestions
                label="tags.suggestions"
                names={suggestTags(tagNames, tags)}
                onPick={(tag) => {
                  setTags(pickTag(tags, tag));
                }}
              />
            </div>
          </>
        )}

        {failure !== null && (
          <p role="alert" className="m-0 rounded-[10px] bg-bad-soft px-3 py-2.5 text-[13px] text-bad">
            {t(`error.${failure}`)}
          </p>
        )}
        {lost && (
          <div className="grid justify-items-start gap-2 text-[13px]">
            <p className="m-0">
              {t('editor.lost')} {(editing?.attachments.length ?? 0) > 0 && t('editor.lost.attachments')}
            </p>
            <Button disabled={saving} onClick={saveToPersonal}>
              {t('editor.lost.save')}
            </Button>
          </div>
        )}
      </div>
      <div className="flex justify-end gap-2 border-t border-line px-[18px] py-3">
        <DialogClose asChild>
          <Button>{t('editor.cancel')}</Button>
        </DialogClose>
        <Button type="submit" variant="primary" disabled={saving || (editing === null && writable.length === 0)}>
          {saving ? t('editor.saving') : t('editor.save')}
        </Button>
      </div>
    </form>
  );
}

function splitLines(text: string): string[] {
  return text
    .split('\n')
    .map((part) => part.trim())
    .filter((part) => part !== '');
}

function Problem({ id, message }: { id: string; message: string }) {
  return (
    <p id={id} className="m-0 text-xs text-bad">
      {message}
    </p>
  );
}

/**
 * An uncontrolled input for a concealed value. React would mirror a controlled value into the `value` attribute;
 * uncontrolled inputs keep the secret in the DOM property only, never in an attribute.
 */
function SecretInput({
  id,
  multiline,
  visible,
  placeholder,
  register,
}: {
  id: string;
  multiline: boolean;
  visible: boolean;
  placeholder: string;
  register: (element: ValueElement | null) => () => void;
}) {
  const common = { id, placeholder, spellCheck: false, autoComplete: 'off', ref: register };
  if (multiline) {
    // -webkit-text-security masks a text area in WebKit and Chromium webviews (and Firefox ≥ 125).
    return <Textarea {...common} className={cn('font-mono', !visible && '[-webkit-text-security:disc]')} />;
  }
  return <Input {...common} type={visible ? 'text' : 'password'} className="font-mono" />;
}
