import { useCallback, useState } from 'react';
import { useBackend } from '../backend/context';
import { MAX_WITNESSES, type TransparencyBackend, type TransparencyView } from '../backend/transparency-types';
import type { BackendErrorCode } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Input, Label, Textarea } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { useNow } from '../lib/useNow';
import { AcceptAlarmDialog, TransparencyFacts } from './AlertsView';

/** The transparency card of the security center, shown where the backend has the transparency log. */
export function TransparencySection({ onChanged }: { onChanged: () => void }) {
  const transparency = useBackend().transparency;
  if (transparency === undefined) {
    return null;
  }
  return <TransparencyCard transparency={transparency} onChanged={onChanged} />;
}

/**
 * The transparency log of account logs (spec/20 §5, OI-203): every opening scans the tree; the status, the verdict on
 * the own log, the witnesses with their newest co-signature, the alarm with its acceptance and the witness setting.
 */
export function TransparencyCard({ transparency, onChanged }: { transparency: TransparencyBackend; onChanged: () => void }) {
  const { t } = useI18n();
  const load = useCallback(() => transparency.getTransparency(), [transparency]);
  const { state, reload } = useAsync(load);
  return (
    <section aria-labelledby="transparency-heading" className="flex flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3.5">
      <h3 id="transparency-heading" className="m-0 text-sm font-semibold">
        {t('transparency.title')}
      </h3>
      <p className="m-0 text-xs text-muted">{t('transparency.hint')}</p>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <Status
          view={state.data}
          transparency={transparency}
          onChanged={() => {
            reload();
            onChanged();
          }}
        />
      )}
    </section>
  );
}

function Status({ view, transparency, onChanged }: { view: TransparencyView; transparency: TransparencyBackend; onChanged: () => void }) {
  const { t, relative } = useI18n();
  const now = useNow();
  const [reviewing, setReviewing] = useState(false);
  const open = view.conflicts.some((c) => !c.acknowledged);
  return (
    <div className="flex flex-col gap-2 text-[13px]">
      {!view.on && <p className="m-0 text-warn">{t('transparency.local')}</p>}
      <p className="m-0">
        {t('transparency.size', { size: view.size })} ·{' '}
        {view.threshold === 0
          ? t('transparency.noWitnesses')
          : t('transparency.witnessed', { witnessed: view.witnessed, threshold: view.threshold, count: view.witnesses.length })}
      </p>
      <TransparencyFacts view={view} />
      {view.ownStale && <p className="m-0 text-warn">{t('alerts.own-unwitnessed.body')}</p>}
      {view.problem !== null && (
        <p className="m-0 text-warn">{t('transparency.problem', { error: t(`error.${view.problem as BackendErrorCode}`) })}</p>
      )}
      {view.on && view.problem === 'tree-generation' && (
        <GenerationForm current={view.generation} transparency={transparency} onSaved={onChanged} />
      )}
      {view.pqLow && <p className="m-0 text-warn">{t('transparency.pqLow')}</p>}
      {(view.alarm !== null || open) && (
        <div>
          <Button
            size="sm"
            variant="danger"
            onClick={() => {
              setReviewing(true);
            }}
          >
            {t('alerts.review')}
          </Button>
        </div>
      )}
      {view.witnesses.length > 0 && (
        <section aria-labelledby="witnesses-heading">
          <h4 id="witnesses-heading" className="m-0 text-[13px] font-semibold text-muted">
            {t('transparency.witnesses')}
          </h4>
          <ul className="m-0 list-none p-0">
            {view.witnesses.map((w) => (
              <li key={w.name} className="flex flex-wrap items-center gap-2 py-0.5">
                <span className="font-mono text-xs">{t('transparency.witness', { name: w.name, size: w.size })}</span>
                <span className="text-xs text-faint">{w.at === null ? t('transparency.witness.never') : relative(w.at, now)}</span>
                <Badge>{t(w.postQuantum ? 'transparency.witness.postQuantum' : 'transparency.witness.classical')}</Badge>
                {w.invalid && <Badge tone="bad">{t('transparency.witness.invalid')}</Badge>}
                {w.stale && <Badge tone="warn">{t('transparency.witness.stale')}</Badge>}
              </li>
            ))}
          </ul>
        </section>
      )}
      {view.on && <WitnessForm view={view} transparency={transparency} onSaved={onChanged} />}
      <AcceptAlarmDialog
        alertId={reviewing ? (view.alarm === null ? 'transparency-conflicts' : 'transparency-alarm') : null}
        onClose={() => {
          setReviewing(false);
        }}
        onDone={onChanged}
      />
    </div>
  );
}

/** The new generation of the tree, which the user knows from the operator on another channel (CL-1). */
function GenerationForm({ current, transparency, onSaved }: { current: number; transparency: TransparencyBackend; onSaved: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [generation, setGeneration] = useState('');
  return (
    <div className="flex flex-wrap items-end gap-2">
      <Label className="flex flex-col gap-1">
        {t('transparency.generation', { generation: current })}
        <Input
          type="number"
          min={current + 1}
          className="w-24"
          value={generation}
          onChange={(event) => {
            setGeneration(event.target.value);
          }}
        />
      </Label>
      <Button
        size="sm"
        onClick={() => {
          transparency.confirmGeneration(Number(generation)).then(() => {
            notify(t('transparency.generation.done'));
            onSaved();
          }, fail);
        }}
      >
        {t('transparency.generation.confirm')}
      </Button>
    </div>
  );
}

/** The witnesses this device requires (TL-5): verifier keys one per line and the number of co-signatures needed. */
function WitnessForm({ view, transparency, onSaved }: { view: TransparencyView; transparency: TransparencyBackend; onSaved: () => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [keys, setKeys] = useState(view.witnesses.flatMap((w) => w.keys).join('\n'));
  const [threshold, setThreshold] = useState(view.threshold);
  const save = () => {
    const list = keys.split(/\s+/).filter((k) => k !== '');
    transparency.setWitnesses(list, threshold).then(() => {
      notify(t('transparency.edit.saved'));
      onSaved();
    }, fail);
  };
  return (
    <details>
      <summary className="cursor-pointer text-[13px] font-semibold">{t('transparency.edit')}</summary>
      <div className="mt-2 flex max-w-xl flex-col gap-2">
        <Label className="flex flex-col gap-1">
          {t('transparency.edit.keys')}
          <Textarea
            rows={3}
            spellCheck={false}
            className="font-mono text-xs"
            value={keys}
            onChange={(event) => {
              setKeys(event.target.value);
            }}
          />
        </Label>
        <Label className="flex flex-col gap-1">
          {t('transparency.edit.threshold')}
          <Input
            type="number"
            min={0}
            max={MAX_WITNESSES}
            className="w-24"
            value={threshold}
            onChange={(event) => {
              setThreshold(Number(event.target.value));
            }}
          />
        </Label>
        <div>
          <Button size="sm" onClick={save}>
            {t('transparency.edit.save')}
          </Button>
        </div>
      </div>
    </details>
  );
}
