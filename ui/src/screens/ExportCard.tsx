import { useId, useState } from 'react';
import { useBackend } from '../backend/context';
import type { ExportBackend, ExportFormat, ExportResult } from '../backend/export-types';
import type { VaultSummary } from '../backend/types';
import { Choice, FormDialog } from '../components/formdialog';
import { useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Label, Select } from '../components/ui/input';
import { useI18n } from '../i18n';

/** The export card of the settings, shown where the backend has it. */
export function ExportSection() {
  const { exporter } = useBackend();
  if (exporter === undefined) {
    return null;
  }
  return <ExportCard exporter={exporter} />;
}

/** Exports (spec/05 §15.2): the encrypted backup and the files for another password manager. */
export function ExportCard({ exporter }: { exporter: ExportBackend }) {
  const { t } = useI18n();
  const notify = useToast();
  const [open, setOpen] = useState(false);
  const [result, setResult] = useState<ExportResult | null>(null);
  return (
    <section aria-labelledby="export-heading" className="flex max-w-md flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
      <h3 id="export-heading" className="m-0 text-sm font-semibold">
        {t('export.title')}
      </h3>
      <p className="m-0 text-xs text-muted">{t('export.hint')}</p>
      <div>
        <Button
          size="sm"
          onClick={() => {
            setOpen(true);
          }}
        >
          {t('export.open')}
        </Button>
      </div>
      {open && (
        <ExportDialog
          exporter={exporter}
          onClose={() => {
            setOpen(false);
          }}
          onSaved={(saved) => {
            setOpen(false);
            if (saved.code === '' && saved.left.length + saved.notes.length === 0) {
              notify(t('export.saved', { count: saved.items }));
              return;
            }
            setResult(saved);
          }}
        />
      )}
      {result !== null && (
        <ResultDialog
          result={result}
          onClose={() => {
            setResult(null);
          }}
        />
      )}
    </section>
  );
}

type PlainFormat = Exclude<ExportFormat, 'backup'>;
const PLAIN_FORMATS: readonly PlainFormat[] = ['cxf', 'csv'];

function ExportDialog({ exporter, onClose, onSaved }: { exporter: ExportBackend; onClose: () => void; onSaved: (result: ExportResult) => void }) {
  const { t } = useI18n();
  const backend = useBackend();
  const id = useId();
  const [plain, setPlain] = useState(false);
  const [format, setFormat] = useState<PlainFormat>('cxf');
  const [vaultId, setVaultId] = useState('');
  const [vaults, setVaults] = useState<VaultSummary[]>([]);
  return (
    <FormDialog
      title={t('export.title')}
      description={t('export.body')}
      submit={t('export.submit')}
      send={async (pin) => {
        const result = await exporter.exportData(plain ? format : 'backup', plain && vaultId !== '' ? [vaultId] : [], pin);
        if (result.saved) {
          onSaved(result);
        }
      }}
      onClose={onClose}
    >
      <Choice
        name={id}
        checked={!plain}
        title={t('export.backup')}
        hint={t('export.backup.hint')}
        onChoose={() => {
          setPlain(false);
        }}
      />
      <Choice
        name={id}
        checked={plain}
        title={t('export.plain')}
        hint={t('export.plain.hint')}
        onChoose={() => {
          setPlain(true);
          backend.getOverview().then(
            (overview) => {
              setVaults(overview.vaults);
            },
            () => {
              setVaults([]); // "all vaults" is left to choose
            },
          );
        }}
      />
      {plain && (
        <div className="flex flex-wrap gap-3">
          <div className="flex flex-col gap-1">
            <Label htmlFor={`${id}-format`}>{t('export.format')}</Label>
            <Select
              id={`${id}-format`}
              value={format}
              onChange={(event) => {
                setFormat(event.target.value as PlainFormat);
              }}
            >
              {PLAIN_FORMATS.map((f) => (
                <option key={f} value={f}>
                  {t(`export.format.${f}`)}
                </option>
              ))}
            </Select>
          </div>
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <Label htmlFor={`${id}-vault`}>{t('export.vaults')}</Label>
            <Select
              id={`${id}-vault`}
              value={vaultId}
              onChange={(event) => {
                setVaultId(event.target.value);
              }}
            >
              <option value="">{t('export.vaults.all')}</option>
              {vaults.map((vault) => (
                <option key={vault.id} value={vault.id}>
                  {vault.name}
                </option>
              ))}
            </Select>
          </div>
        </div>
      )}
    </FormDialog>
  );
}

/** What the file cannot tell: the code that opens a backup, and what is missing in it. */
function ResultDialog({ result, onClose }: { result: ExportResult; onClose: () => void }) {
  const { t } = useI18n();
  const [noted, setNoted] = useState(result.code === '');
  return (
    <FormDialog
      title={t(result.code === '' ? 'export.done.plain' : 'export.done.backup')}
      description={t(result.code === '' ? 'export.done.plain.body' : 'export.done.backup.body')}
      submit={t('export.done.close')}
      cancel={null}
      ready={noted}
      send={() => {
        onClose();
        return Promise.resolve();
      }}
      onClose={() => {
        if (noted) {
          onClose();
        }
      }}
    >
      {result.code !== '' && <p className="m-0 rounded-lg border border-line bg-side px-3 py-2 font-mono text-base break-all select-all">{result.code}</p>}
      {result.left.length > 0 && <p className="m-0 text-warn">{t('export.left', { vaults: result.left.join(', ') })}</p>}
      {result.notes.length > 0 && (
        <div>
          <p className="m-0 text-warn">{t('export.notes')}</p>
          <ul className="m-0 pl-5">
            {result.notes.map((note) => (
              <li key={`${note.code} ${note.title}`}>{t(`export.note.${note.code}`, { title: note.title })}</li>
            ))}
          </ul>
        </div>
      )}
      {result.code !== '' && (
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={noted}
            onChange={(event) => {
              setNoted(event.target.checked);
            }}
          />
          {t('export.done.noted')}
        </label>
      )}
    </FormDialog>
  );
}
