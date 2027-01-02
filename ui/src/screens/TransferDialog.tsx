import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { useBackend } from '../backend/context';
import type { TransferredItem, TransferResult, TransferTarget } from '../backend/transfer-types';
import { errorCode, type VaultSummary } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { Note } from '../components/note';
import { useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Dialog, DialogContent } from '../components/ui/dialog';
import { useI18n, type I18n } from '../i18n';
import { cn } from '../lib/cn';
import { quoted } from '../lib/quoted';
import { useAsync } from '../lib/useAsync';

interface TransferDialogProps {
  items: { id: string; title: string; vaultId: string }[];
  vaults: VaultSummary[];
  /** Called with what was done, null for nothing. */
  onClose: (done: 'move' | 'copy' | null) => void;
  /** Creates a vault; left out by hosts that cannot. */
  onNewVault?: (() => void) | undefined;
  onTrash: () => void;
  /** Called when the app was locked while a step ran; this dialog is gone by then. */
  onInterrupted: (what: 'move' | 'copy') => void;
}

/** Where an item is after the last step that did something with it, and in which vault its copy is or was to be. */
type Placed = Pick<TransferredItem, 'place' | 'open'> & { vault: string };

type Phase =
  /** before is the target whose readers the user agreed to when something changed. */
  | { kind: 'choose'; before: TransferTarget | null }
  | { kind: 'run'; target: TransferTarget; done: number; total: number }
  | { kind: 'result'; target: TransferTarget; code: TransferResult['code']; retry: boolean };

/**
 * Moves or copies items to another vault (spec/04 §5.1): what would happen, then step after step, then what did not work. Nobody
 * reads the items who was not shown here: every step carries the readers of the plan, and one more stops it.
 */
export function TransferDialog({ items, vaults, onClose, onNewVault, onTrash, onInterrupted }: TransferDialogProps) {
  const i18n = useI18n();
  const { t, tp } = i18n;
  const backend = useBackend();
  const notify = useToast();
  const [phase, setPhase] = useState<Phase>({ kind: 'choose', before: null });
  const [wanted, setWanted] = useState<'move' | 'copy'>('move');
  const [vaultId, setVaultId] = useState<string | null>(null);
  /** The items that are still to go, and where the others are. */
  const [open, setOpen] = useState(() => items.map((item) => item.id));
  const [places, setPlaces] = useState<ReadonlyMap<string, Placed>>(new Map());
  const [stopping, setStopping] = useState(false);
  const stop = useRef(false);
  const stopped = () => stop.current;

  const load = useCallback(
    () => backend.planTransfer(open, wanted === 'move').then((plan) => ({ ...plan, open, wanted })),
    [backend, open, wanted],
  );
  const { state, reload } = useAsync(load);
  // While a new plan loads, the old one is only shown if it is for the same question.
  const plan = state.status === 'ok' && state.data.open === open && state.data.wanted === wanted ? state.data : null;
  const what = plan?.readOnly === true ? 'copy' : wanted;

  const run = async (target: TransferTarget, steps: string[][]) => {
    const now = new Map(places);
    const total = steps.flat().length;
    let result: TransferResult = { items: [], code: '', retry: true };
    let done = 0;
    stop.current = false;
    setStopping(false);
    for (const step of steps) {
      setPhase({ kind: 'run', target, done, total });
      try {
        result = await backend.transferItems(step, target.vaultId, what === 'move', target.shown);
      } catch (error) {
        const code = errorCode(error);
        if (code === 'locked') {
          onInterrupted(what);
          return;
        }
        result = { items: [], code, retry: true }; // nothing was tried
      }
      for (const { id, place, open } of result.items) {
        // A step that broke off says "source" also for an item it did not get to; the copy of an earlier one is there all the same.
        if (result.code === '' || place !== 'source' || !copied(now.get(id))) {
          now.set(id, { place, open, vault: target.name });
        }
      }
      if (result.code !== '') {
        break;
      }
      done += step.length;
      if (stopped()) {
        break;
      }
    }
    const rest = steps.flat().filter((id) => now.get(id)?.open !== false);
    setPlaces(now);
    if (rest.length === 0 && [...now.values()].every((item) => item.place === 'target' && item.vault === target.name)) {
      notify(tp('transfer.done', now.size, { vault: target.name }));
      onClose(what);
      return;
    }
    setOpen(rest);
    setPhase(
      result.code === 'changed' && rest.length > 0
        ? { kind: 'choose', before: target }
        : { kind: 'result', target, code: result.code, retry: result.retry && rest.length > 0 },
    );
  };

  const close = () => {
    if (phase.kind === 'run') {
      stop.current = true;
      setStopping(true);
      return;
    }
    onClose([...places.values()].some((item) => item.place !== 'source') ? what : null);
  };

  const frame = (title: string, description: string, body: ReactNode, buttons: ReactNode) => (
    <Dialog open onOpenChange={close}>
      <DialogContent title={title} description={description} className="top-[6vh]! max-h-[88vh]!">
        {body}
        <div className="flex flex-none justify-end gap-2 px-[18px] py-3">{buttons}</div>
      </DialogContent>
    </Dialog>
  );

  if (phase.kind === 'run') {
    const { target, done, total } = phase;
    const text = t('transfer.progress', { done, total });
    return frame(
      t(`transfer.${what}.running`, { vault: target.name }),
      text,
      <progress className="mx-[18px] mt-4 accent-accent" aria-label={text} value={done} max={total} />,
      <Button disabled={stopping} onClick={close}>
        {stopping ? t('transfer.stopping') : t('transfer.stop')}
      </Button>,
    );
  }

  if (phase.kind === 'result') {
    const { target, code, retry } = phase;
    const full = code === 'storage-full';
    // The notes say what was saved.
    const reason = code === '' || code === 'saved-unread' ? '' : t(`error.${code}`).replace(' Es wurde nichts gespeichert.', '');
    return frame(
      open.length > 0 || code !== '' ? t('transfer.partial') : t('transfer.result'),
      full ? t('transfer.full') : reason,
      <div className="flex min-h-0 flex-col gap-2 overflow-y-auto px-[18px] pt-4">
        {outcome(items, places, open, vaults, i18n)}
      </div>,
      <>
        {full && <Button onClick={onTrash}>{t('transfer.trash')}</Button>}
        {retry && (
          <Button
            onClick={() => {
              void run(target, target.steps.map((step) => step.filter((id) => open.includes(id))).filter((step) => step.length > 0));
            }}
          >
            {t('error.retry')}
          </Button>
        )}
        <Button variant="primary" onClick={close}>
          {t('transfer.close')}
        </Button>
      </>,
    );
  }

  const cancel = <Button onClick={close}>{t('confirm.cancel')}</Button>;
  if (plan !== null && plan.targets.length === 0) {
    return frame(
      t('transfer.none.title'),
      t('transfer.none.body'),
      null,
      <>
        {cancel}
        {onNewVault !== undefined && (
          <Button variant="primary" onClick={onNewVault}>
            {t('vault.new')}
          </Button>
        )}
      </>,
    );
  }
  const target = plan?.targets.find((candidate) => candidate.vaultId === vaultId && candidate.steps.length > 0);
  const { before } = phase;
  return frame(
    tp('transfer.title', open.length),
    plan?.readOnly === true ? t('transfer.readOnly') : t('transfer.body'),
    <>
      {before !== null && plan !== null && (
        <Changed
          before={before}
          now={plan.targets.find((v) => v.vaultId === before.vaultId)}
          places={[...places.values()].filter((item) => item.vault === before.name)}
          open={open.length}
        />
      )}
      <fieldset className="mx-[18px] mt-3 mb-0 grid flex-none grid-cols-2 gap-1 rounded-lg border border-line bg-side p-1">
        <legend className="sr-only">{t('transfer.what')}</legend>
        {(['move', 'copy'] as const).map((way) => (
          <label
            key={way}
            className={cn(
              'rounded-md px-2 py-1 text-center text-sm focus-within:outline-2 focus-within:outline-accent',
              what === way ? 'bg-panel font-semibold' : 'text-muted',
              plan?.readOnly === true && way === 'move' && 'opacity-50',
            )}
          >
            <input
              type="radio"
              className="sr-only"
              name="transfer-what"
              checked={what === way}
              disabled={plan?.readOnly === true && way === 'move'}
              onChange={() => {
                setWanted(way);
              }}
            />
            {t(`transfer.${way}`)}
          </label>
        ))}
      </fieldset>
      {plan !== null ? (
        <Targets targets={plan.targets} chosen={target?.vaultId ?? null} onChoose={setVaultId} />
      ) : state.status === 'error' ? (
        <ErrorState code={state.code} onRetry={reload} />
      ) : (
        <LoadingState />
      )}
      {target !== undefined && <Consequences target={target} move={what === 'move'} />}
    </>,
    <>
      {cancel}
      <Button
        variant="primary"
        disabled={target === undefined}
        onClick={() => {
          const { steps } = target as TransferTarget;
          void run(target as TransferTarget, steps);
        }}
      >
        {target === undefined ? t(`transfer.${what}`) : tp(`transfer.${what}.to`, target.steps.flat().length, { vault: target.name })}
      </Button>
    </>,
  );
}

/** An item whose copy is in the target, or may be, and that is still at the old place. */
const copied = (item?: Placed) => item?.place === 'both' || item?.place === 'unknown';

/** Why the user is asked again, and how far it got; before and now are the same vault. */
function Changed({ before, now, places, open }: { before: TransferTarget; now: TransferTarget | undefined; places: Placed[]; open: number }) {
  const { t, tp, list } = useI18n();
  const added = (now?.readers ?? []).filter((reader) => !before.shown.includes(reader.id)).map((reader) => reader.name);
  const done = places.filter((item) => item.place === 'target').length;
  const vault = before.name;
  return (
    <div role="alert" className="mx-[18px] mt-3 flex-none text-sm">
      <b className="block">{added.length > 0 ? tp('transfer.changed.reader', added.length, { names: list(added) }) : t('transfer.changed')}</b>
      {done > 0 && t('transfer.changed.partial', { done, total: done + open, vault })}{' '}
      {places.some(copied) ? t('transfer.changed.copied', { vault }) : done === 0 && t('transfer.changed.nothing')}
    </div>
  );
}

/** The vaults. Nothing is chosen beforehand; those that take nothing say why. */
function Targets({ targets, chosen, onChoose }: { targets: TransferTarget[]; chosen: string | null; onChoose: (vaultId: string) => void }) {
  const { t, tp } = useI18n();
  const id = useId();
  const row = useRef<HTMLLabelElement>(null);
  // The list shrinks when the consequences of the choice appear below it.
  useEffect(() => {
    row.current?.scrollIntoView({ block: 'nearest' });
  }, [chosen]);
  const audience = ({ readers, machines }: TransferTarget) =>
    [
      ...(readers.length > 0 || machines === 0 ? [tp('transfer.people', readers.length + 1)] : []),
      ...(machines > 0 ? [tp('transfer.machines', machines)] : []),
    ].join(' · ');
  return (
    <div role="radiogroup" aria-labelledby={`${id}-to`} className="mx-[18px] mt-2 flex min-h-28 shrink-[9] flex-col">
      <span id={`${id}-to`} className="text-xs font-medium text-muted">
        {t('transfer.to')}
      </span>
      <div className="mt-1 min-h-0 overflow-y-auto rounded-xl border border-line">
        {targets.map((target) => {
          const blocked = target.steps.length === 0;
          return (
            <label
              key={target.vaultId}
              ref={target.vaultId === chosen ? row : undefined}
              className={cn(
                'flex items-center gap-2.5 border-b border-line px-3 py-2 text-sm last:border-b-0',
                target.vaultId === chosen && 'bg-accent-soft',
                blocked && 'text-faint',
              )}
            >
              <input
                type="radio"
                name={id}
                disabled={blocked}
                checked={target.vaultId === chosen}
                onChange={() => {
                  onChoose(target.vaultId);
                }}
              />
              <span className="min-w-0 flex-1 truncate">
                {target.name}{' '}
                {target.owner !== '' && <span className="text-xs text-muted">{t('transfer.owner', { owner: target.owner })}</span>}
              </span>{' '}
              <span className="flex-none text-xs text-muted">
                {target.blocked === '' ? audience(target) : t(`stay.${target.blocked}`)}
              </span>
            </label>
          );
        })}
      </div>
    </div>
  );
}

/** What follows from the choice. Who reads the items then stands right above the button and is never scrolled away by the rest. */
function Consequences({ target, move }: { target: TransferTarget; move: boolean }) {
  const { t, tp, list, date } = useI18n();
  const { readers, machines, owner } = target;
  const names = readers.map((reader) => reader.name);
  if (machines > 0) {
    names.push(tp('transfer.machines', machines));
  }
  const foreign = target.ofOrg ? t('transfer.foreign.org', { owner }) : t('transfer.foreign', { owner });
  const limits = [
    target.emergency.length > 0 && t('transfer.emergency', { names: list(target.emergency) }),
    move && owner !== '' && foreign,
    move && target.until !== null && t('transfer.until', { date: date(target.until) }),
    move && target.noReturn && t('transfer.noReturn'),
  ].filter((text) => text !== false);
  const setup = target.setup.map(({ kind, name }) => t(`setup.${kind}`, { name }));
  return (
    <>
      <div className="mx-[18px] mt-2 flex min-h-12 flex-col gap-2 overflow-y-auto text-[13px] *:shrink-0">
        {target.losers.length > 0 && (
          <Note tone="warn" icon="alert" title={tp('transfer.losers', target.losers.length, { names: list(target.losers) })}>
            {t('transfer.losers.body')}
          </Note>
        )}
        {target.stays.length > 0 && (
          <p className="m-0 text-muted">
            {t('transfer.stays')} {target.stays.map((item) => `„${item.title}“ (${t(`stay.${item.reason}`)})`).join(', ')}
          </p>
        )}
        <Note tone="info" icon="history">
          {!move && t('transfer.copyNote')}
          {setup.length > 0 && <p className="m-0">{t('transfer.setup', { list: list(setup) })}</p>}
          {move && t('transfer.versions', { vaults: list(quoted(target.sources.map((source) => source.name))) })}
        </Note>
      </div>
      {names.length + limits.length > 0 && (
        <div className="mx-[18px] mt-2 max-h-[22vh] flex-none overflow-y-auto">
          <Note
            tone="warn"
            icon="users"
            {...(names.length > 0 && { title: tp('transfer.readers', readers.length + machines, { names: list(names) }) })}
          >
            {names.length > 0 && t('transfer.readers.body')} {limits.join(' ')}
          </Note>
        </div>
      )}
    </>
  );
}

/** What became of the items: one note for everything that ended the same way, with the names. */
function outcome(
  items: TransferDialogProps['items'],
  places: ReadonlyMap<string, Placed>,
  open: string[],
  vaults: VaultSummary[],
  { t, tp, list }: I18n,
): ReactNode {
  const kinds = [
    { place: 'target', title: 'transfer.done', tone: 'ok', icon: 'check' },
    { place: 'newer', title: 'transfer.both', tone: 'warn', icon: 'alert' },
    { place: 'both', title: 'transfer.both', tone: 'warn', icon: 'alert' },
    { place: 'unknown', title: 'transfer.unknown', tone: 'warn', icon: 'alert' },
    { place: 'gone', title: 'transfer.gone', tone: 'info', icon: 'history' },
  ] as const;
  /** "source" is also what was not tried. */
  const rest = items.filter(({ id }) => open.includes(id) && (places.get(id)?.place ?? 'source') === 'source');
  return (
    <>
      {[...new Set([...places.values()].map((item) => item.vault))].flatMap((vault) =>
        kinds.map(({ place, title, tone, icon }) => {
          const these = items.filter(({ id }) => places.get(id)?.place === place && places.get(id)?.vault === vault);
          const source = vaults.filter((v) => these.some((item) => item.vaultId === v.id)).map((v) => v.name);
          const body = {
            newer: t('transfer.newer.body', { source: list(quoted(source)), vault }),
            both: t('transfer.both.body'),
            unknown: t('transfer.unknown.body'),
            gone: t('transfer.gone.body'),
          } as Partial<Record<string, string>>;
          return (
            these.length > 0 && (
              <Note key={`${place} ${vault}`} tone={tone} icon={icon} title={tp(title, these.length, { vault })}>
                {place !== 'target' && <p className="m-0">{list(quoted(these.map((item) => item.title)))}</p>}
                {body[place]}
              </Note>
            )
          );
        }),
      )}
      {rest.length > 0 && (
        <Note tone="bad" icon="alert" title={tp('transfer.rest', rest.length)}>
          {list(quoted(rest.map((item) => item.title)))}
        </Note>
      )}
    </>
  );
}
