import { useId, useState } from 'react';
import { useBackend } from '../backend/context';
import {
  IMPORT_FORMATS,
  type ImportBackend,
  type ImportFile,
  type ImportFormat,
  type ImportNote,
  type ImportPreview,
  type ImportResult,
} from '../backend/import-types';
import { ITEM_TYPES, type VaultSummary } from '../backend/types';
import { useFailure } from '../components/toast';
import { Button } from '../components/ui/button';
import { Input, Label, Select } from '../components/ui/input';
import { useI18n, type MessageKey } from '../i18n';

/** The "Importieren" view of the sidebar, shown where the backend has the import dialog (spec/11 IE-24). */
export function ImportSection({ vaults, onChanged }: { vaults: VaultSummary[]; onChanged: () => void }) {
  const importer = useBackend().importer;
  if (importer === undefined) {
    return null;
  }
  return <ImportView importer={importer} vaults={vaults} onChanged={onChanged} />;
}

type Step =
  | { kind: 'start' }
  | { kind: 'file'; file: ImportFile; preview: ImportPreview | null }
  | { kind: 'done'; result: ImportResult };

/**
 * The import dialog: pick a file, choose the format and the target vault, open the file with its password (or
 * export code) and confirm an expensive key derivation (IE-7), check the summary of IE-19, import.
 */
export function ImportView({
  importer,
  vaults,
  onChanged,
}: {
  importer: ImportBackend;
  vaults: VaultSummary[];
  onChanged: () => void;
}) {
  const { t, tp } = useI18n();
  const fail = useFailure();
  const ids = { format: useId(), vault: useId(), dup: useId(), password: useId() };
  const writable = vaults.filter((v) => v.writable);
  const [step, setStep] = useState<Step>({ kind: 'start' });
  const [format, setFormat] = useState<ImportFormat | 'auto'>('auto');
  const [vaultId, setVaultId] = useState('');
  const [allowDuplicates, setAllowDuplicates] = useState(false);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const target = writable.some((v) => v.id === vaultId) ? vaultId : (writable[0]?.id ?? '');

  const reset = () => {
    setStep({ kind: 'start' });
    setFormat('auto');
    setAllowDuplicates(false);
    setPassword('');
  };

  const choose = () => {
    importer.chooseImportFile().then((file) => {
      if (file === null) {
        return;
      }
      setPassword('');
      setFormat('auto');
      setStep({ kind: 'file', file, preview: null });
    }, fail);
  };

  const preview = (file: ImportFile, withPassword: boolean, confirmKdf: boolean) => {
    setBusy(true);
    importer
      .importPreview({
        format,
        vaultId: target,
        password: withPassword ? password : null,
        allowDuplicates,
        confirmKdf,
      })
      .then(
        (result) => {
          setStep({ kind: 'file', file, preview: result });
        },
        fail,
      )
      .finally(() => {
        setBusy(false);
      });
  };

  const cancel = () => {
    importer.cancelImport().then(reset, fail);
  };

  const commit = () => {
    setBusy(true);
    importer
      .importCommit()
      .then(
        (result) => {
          setPassword('');
          setStep({ kind: 'done', result });
          onChanged();
        },
        fail,
      )
      .finally(() => {
        setBusy(false);
      });
  };

  const formatName = (f: ImportFormat) => t(`import.format.${f}` as MessageKey);
  const note = (n: ImportNote) => t(`import.note.${n.code}` as MessageKey);

  return (
    <section aria-labelledby="import-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <div>
        <h2 id="import-heading" className="m-0 text-xl font-semibold">
          {t('import.title')}
        </h2>
        <p className="m-0 text-sm text-muted">{t('import.hint')}</p>
      </div>
      {step.kind === 'start' && (
        <div>
          <Button variant="primary" onClick={choose}>
            {t('import.choose')}
          </Button>
        </div>
      )}
      {step.kind === 'done' && (
        <div role="status" className="flex flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
          <p className="m-0 font-medium">{tp('import.done', step.result.imported)}</p>
          {step.result.duplicates > 0 && <p className="m-0 text-muted">{tp('import.done.duplicates', step.result.duplicates)}</p>}
          <div>
            <Button onClick={reset}>{t('import.again')}</Button>
          </div>
        </div>
      )}
      {step.kind === 'file' && (
        <div className="flex flex-col gap-3 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
          <p className="m-0">
            <span className="text-muted">{t('import.file')}: </span>
            <span className="font-medium break-all">{step.file.name}</span>
          </p>
          {step.preview === null && (
            <form
              noValidate
              className="flex flex-col gap-3"
              onSubmit={(event) => {
                event.preventDefault();
                preview(step.file, false, false);
              }}
            >
              <div className="flex flex-col gap-1">
                <Label htmlFor={ids.format}>{t('import.format')}</Label>
                <Select
                  id={ids.format}
                  value={format}
                  onChange={(event) => {
                    setFormat(event.target.value as ImportFormat | 'auto');
                  }}
                >
                  {step.file.format !== '' && (
                    <option value="auto">{t('import.format.auto', { format: formatName(step.file.format) })}</option>
                  )}
                  {step.file.format === '' && <option value="auto">{t('import.format.unknown')}</option>}
                  {IMPORT_FORMATS.map((f) => (
                    <option key={f} value={f}>
                      {formatName(f)}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor={ids.vault}>{t('import.vault')}</Label>
                <Select
                  id={ids.vault}
                  value={target}
                  onChange={(event) => {
                    setVaultId(event.target.value);
                  }}
                >
                  {writable.map((v) => (
                    <option key={v.id} value={v.id}>
                      {v.name}
                    </option>
                  ))}
                </Select>
                {writable.length === 0 && <p className="m-0 text-bad">{t('import.noVault')}</p>}
              </div>
              <div className="flex items-start gap-2">
                <input
                  id={ids.dup}
                  type="checkbox"
                  checked={allowDuplicates}
                  onChange={(event) => {
                    setAllowDuplicates(event.target.checked);
                  }}
                />
                <label htmlFor={ids.dup}>{t('import.duplicates.allow')}</label>
              </div>
              <div className="flex gap-2">
                <Button type="submit" variant="primary" disabled={busy || target === '' || (step.file.format === '' && format === 'auto')}>
                  {t('import.preview')}
                </Button>
                <Button onClick={cancel}>{t('import.cancel')}</Button>
              </div>
            </form>
          )}
          {busy && <p role="status" className="m-0 text-muted">{t('import.running')}</p>}
          {step.preview?.state === 'password' && (
            <form
              noValidate
              className="flex flex-col gap-2"
              onSubmit={(event) => {
                event.preventDefault();
                preview(step.file, true, false);
              }}
            >
              <Label htmlFor={ids.password}>
                {step.preview.format === 'symbolon' ? t('import.password.code') : t('import.password')}
              </Label>
              <Input
                id={ids.password}
                type="password"
                autoComplete="off"
                spellCheck={false}
                value={password}
                onChange={(event) => {
                  setPassword(event.target.value);
                }}
              />
              <p className="m-0 text-xs text-muted">{t('import.password.hint')}</p>
              {step.preview.wrongPassword && (
                <p role="alert" className="m-0 text-bad">
                  {step.preview.format === 'symbolon' ? t('import.password.wrongCode') : t('import.password.wrong')}
                </p>
              )}
              <div className="flex gap-2">
                <Button type="submit" variant="primary" disabled={busy}>
                  {t('import.password.submit')}
                </Button>
                <Button onClick={cancel}>{t('import.cancel')}</Button>
              </div>
            </form>
          )}
          {step.preview?.state === 'kdf' && step.preview.kdf !== null && (
            <div role="alert" className="flex flex-col gap-2">
              <h3 className="m-0 text-base font-semibold">{t('import.kdf.title')}</h3>
              <p className="m-0">
                {t('import.kdf.body', {
                  kind: step.preview.kdf.kind,
                  iterations: step.preview.kdf.iterations,
                  memory: step.preview.kdf.memoryMiB,
                  lanes: step.preview.kdf.parallelism,
                })}
              </p>
              <div className="flex gap-2">
                <Button
                  variant="primary"
                  disabled={busy}
                  onClick={() => {
                    preview(step.file, password !== '', true);
                  }}
                >
                  {t('import.kdf.continue')}
                </Button>
                <Button onClick={cancel}>{t('import.cancel')}</Button>
              </div>
            </div>
          )}
          {step.preview?.state === 'failed' && (
            <div role="alert" className="flex flex-col gap-2">
              <p className="m-0 text-bad">{t(`import.failed.${step.preview.problem}` as MessageKey)}</p>
              <div>
                <Button onClick={cancel}>{t('import.other')}</Button>
              </div>
            </div>
          )}
          {step.preview?.state === 'ready' && (
            <Summary
              preview={step.preview}
              note={note}
              busy={busy}
              onCommit={commit}
              onCancel={cancel}
            />
          )}
        </div>
      )}
    </section>
  );
}

function Summary({
  preview,
  note,
  busy,
  onCommit,
  onCancel,
}: {
  preview: ImportPreview;
  note: (n: ImportNote) => string;
  busy: boolean;
  onCommit: () => void;
  onCancel: () => void;
}) {
  const { t, tp } = useI18n();
  const typeName = (type: string) => ((ITEM_TYPES as readonly string[]).includes(type) ? t(`type.${type}` as MessageKey) : type);
  return (
    <div className="flex flex-col gap-3">
      <h3 className="m-0 text-base font-semibold">{t('import.summary.title')}</h3>
      <p className="m-0 font-medium">
        {tp('import.summary.items', preview.items)}
        {preview.attachments > 0 && <> {tp('import.summary.attachments', preview.attachments)}</>}
      </p>
      {preview.types.length > 0 && (
        <ul className="m-0 list-none p-0 text-muted">
          {preview.types.map((c) => (
            <li key={c.type}>
              {typeName(c.type)}: {c.count}
            </li>
          ))}
        </ul>
      )}
      {preview.skips.length > 0 && (
        <NoteList
          title={t('import.summary.skips')}
          entries={preview.skips.map((n) => `${n.title} – ${note(n)}${n.partial ? ` (${t('import.summary.partial')})` : ''}`)}
        />
      )}
      {preview.duplicates.length > 0 && <NoteList title={t('import.summary.duplicates')} entries={preview.duplicates} />}
      {preview.hints.length > 0 && (
        <NoteList title={t('import.summary.hints')} entries={preview.hints.map((n) => `${n.title} – ${note(n)}`)} />
      )}
      <p className="m-0 text-xs text-muted">{t('import.summary.isolation', { level: preview.isolation })}</p>
      {preview.reduced && (
        <p role="alert" className="m-0 text-warn">
          {t('import.summary.reduced')}
        </p>
      )}
      <div className="flex gap-2">
        <Button variant="primary" disabled={busy || preview.items === 0} onClick={onCommit}>
          {t('import.commit')}
        </Button>
        <Button onClick={onCancel}>{t('import.cancel')}</Button>
      </div>
    </div>
  );
}

function NoteList({ title, entries }: { title: string; entries: string[] }) {
  return (
    <div>
      <h4 className="m-0 text-sm font-semibold">{title}</h4>
      <ul className="m-0 list-disc pl-5">
        {entries.map((entry, i) => (
          <li key={i} className="break-words">
            {entry}
          </li>
        ))}
      </ul>
    </div>
  );
}
