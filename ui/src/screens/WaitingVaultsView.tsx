import { useCallback, useId, useState } from 'react';
import { useBackend } from '../backend/context';
import type { ConsentBackend, WaitingVault } from '../backend/consent-types';
import { errorCode } from '../backend/types';
import { EmptyState, ErrorState, LoadingState } from '../components/common';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { Input, Label } from '../components/ui/input';
import { useI18n, type I18n } from '../i18n';
import { useAsync } from '../lib/useAsync';

/** The "Wartende Tresore" view of the sidebar, shown where the backend asks for the acceptance of owners. */
export function WaitingVaultsSection({ onChanged }: { onChanged: () => void }) {
  const consent = useBackend().consent;
  if (consent === undefined) {
    return null;
  }
  return <WaitingVaultsView consent={consent} onChanged={onChanged} />;
}

/** Loads the first `pages` pages: every reload asks the server anew. */
async function loadPages(consent: ConsentBackend, pages: number): Promise<{ vaults: WaitingVault[]; more: boolean }> {
  const vaults: WaitingVault[] = [];
  let next: string | null = '';
  for (let i = 0; i < pages && next !== null; i++) {
    const page = await consent.getWaitingVaults(next);
    vaults.push(...page.vaults);
    next = page.next;
  }
  return { vaults, more: next !== null };
}

function titleOf(vault: WaitingVault, { t }: I18n): string {
  const owner = vault.ownerId.slice(0, 8);
  if (vault.kind === 'problem') {
    return t('waiting.problem', { id: vault.id.slice(0, 8) });
  }
  if (vault.kind === 'org') {
    return t('waiting.org', { id: owner });
  }
  if (vault.inUse) {
    return t('waiting.inUse.title', { name: vault.name, owner: vault.ownerName === '' ? t('waiting.inUse.owner', { id: owner }) : vault.ownerName });
  }
  return vault.ownerName === '' ? t('waiting.account.unknown', { id: owner }) : t('waiting.account.known', { name: vault.ownerName });
}

/**
 * The vaults of accounts the user did not accept (spec/05 SH-11, OI-327): who shares them as far as this device knows,
 * the acceptance with a name and the safety number, and for a vault that was in use before the app asked, giving it up.
 * Names and contents of a vault that waits stay unread; the view says so.
 */
export function WaitingVaultsView({ consent, onChanged }: { consent: ConsentBackend; onChanged: () => void }) {
  const i18n = useI18n();
  const { t } = i18n;
  const notify = useToast();
  const fail = useFailure();
  const [pages, setPages] = useState(1);
  const load = useCallback(() => loadPages(consent, pages), [consent, pages]);
  const { state, reload } = useAsync(load);
  const [acceptingId, setAcceptingId] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<ConfirmRequest | null>(null);
  // From the list, so that a reload shows a changed safety number in the open dialog too.
  const accepting = state.status === 'ok' ? state.data.vaults.find((vault) => vault.id === acceptingId) : undefined;
  const changed = () => {
    reload();
    onChanged();
  };
  const decline = (vault: WaitingVault) => {
    setConfirm({
      title: t('waiting.declineDialog.title', { name: vault.name }),
      body: t('waiting.declineDialog.body'),
      confirm: t('waiting.declineDialog.confirm'),
      onConfirm: () => {
        setConfirm(null);
        consent.declineVault(vault.id).then(() => {
          notify(t('waiting.declined'));
          changed();
        }, fail);
      },
    });
  };

  return (
    <section aria-labelledby="waiting-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <div>
        <h2 id="waiting-heading" className="m-0 text-xl font-semibold">
          {t('waiting.title')}
        </h2>
        <p className="m-0 text-sm text-muted">{t('waiting.hint')}</p>
      </div>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && state.data.vaults.length === 0 && <EmptyState icon="users" title={t('waiting.empty')} body="" />}
      {state.status === 'ok' && state.data.vaults.length > 0 && (
        <ul aria-label={t('waiting.title')} className="m-0 flex list-none flex-col gap-2 p-0">
          {state.data.vaults.map((vault) => {
            const title = titleOf(vault, i18n);
            return (
              <li key={vault.id} className="flex flex-wrap items-center gap-3 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="m-0 text-sm font-semibold break-words">{title}</h3>
                    {vault.inUse && <Badge tone="warn">{t('waiting.inUse')}</Badge>}
                  </div>
                  <div className="text-xs text-muted">
                    {vault.kind !== 'problem' && t('waiting.vault', { id: vault.id.slice(0, 8) })}
                    {vault.role !== '' && ` · ${t(`waiting.role.${vault.role}`)}`}
                  </div>
                  {vault.inUse && <p className="m-0 mt-1 text-[13px]">{t('waiting.inUse.body')}</p>}
                  {vault.kind === 'org' && <p className="m-0 mt-1 text-[13px]">{t('waiting.org.body')}</p>}
                  {vault.problem !== null && <p className="m-0 mt-1 text-[13px]">{t(`error.${vault.problem}`)}</p>}
                </div>
                {vault.kind === 'account' && (
                  <div className="flex gap-2">
                    {vault.inUse && (
                      <Button
                        aria-label={t('waiting.declineLabel', { title })}
                        onClick={() => {
                          decline(vault);
                        }}
                      >
                        {t('waiting.decline')}
                      </Button>
                    )}
                    <Button
                      aria-label={t('waiting.acceptLabel', { title })}
                      onClick={() => {
                        setAcceptingId(vault.id);
                      }}
                    >
                      {t('waiting.accept')}
                    </Button>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {state.status === 'ok' && state.data.more && (
        <div>
          <Button
            onClick={() => {
              setPages((n) => n + 1);
            }}
          >
            {t('waiting.more')}
          </Button>
        </div>
      )}
      <ConfirmDialog
        request={confirm}
        onCancel={() => {
          setConfirm(null);
        }}
      />
      <Dialog
        open={accepting !== undefined}
        onOpenChange={() => {
          setAcceptingId(null);
        }}
      >
        {accepting !== undefined && (
          <DialogContent title={t('waiting.dialog.title')} description={t('waiting.dialog.body')}>
            <AcceptForm
              consent={consent}
              vault={accepting}
              onAccepted={() => {
                setAcceptingId(null);
                notify(t('waiting.accepted'));
                changed();
              }}
              onChanged={reload}
            />
          </DialogContent>
        )}
      </Dialog>
    </section>
  );
}

function AcceptForm({
  consent,
  vault,
  onAccepted,
  onChanged,
}: {
  consent: ConsentBackend;
  vault: WaitingVault;
  onAccepted: () => void;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const fail = useFailure();
  const hintId = useId();
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<'invalid' | 'integrity' | null>(null);
  const known = vault.ownerName !== '';
  const submit = () => {
    setBusy(true);
    setProblem(null);
    consent.acceptVaultOwner(vault.id, name).then(onAccepted, (error: unknown) => {
      setBusy(false);
      const code = errorCode(error);
      if (code === 'invalid' || code === 'integrity') {
        setProblem(code);
      } else {
        fail(error);
      }
      if (code !== 'invalid') {
        onChanged();
      }
    });
  };
  return (
    <form
      noValidate
      className="flex flex-col gap-3 px-[18px] py-4 text-sm"
      onSubmit={(event) => {
        event.preventDefault();
        submit();
      }}
    >
      <div>
        <div className="text-xs text-muted">{t('waiting.dialog.number')}</div>
        <p role="group" aria-label={t('waiting.dialog.number')} className="m-0 grid grid-cols-4 gap-x-3 gap-y-1 font-mono text-base tracking-wider">
          {vault.safetyNumber.split(' ').map((group, i) => (
            <span key={i}>{group}</span>
          ))}
        </p>
      </div>
      {problem !== null && (
        <p role="alert" className="m-0 text-[13px] text-bad">
          {t(problem === 'invalid' ? 'waiting.dialog.name.invalid' : 'waiting.dialog.changed')}
        </p>
      )}
      {!known && (
        <Label className="flex flex-col gap-1">
          {t('waiting.dialog.name')}
          <Input
            value={name}
            autoComplete="off"
            spellCheck={false}
            aria-describedby={hintId}
            onChange={(event) => {
              setName(event.target.value);
              setProblem(null);
            }}
          />
          <span id={hintId} className="text-xs font-normal text-muted">
            {t('waiting.dialog.name.hint')}
          </span>
        </Label>
      )}
      <div className="flex justify-end gap-2">
        <DialogClose asChild>
          <Button>{t('confirm.cancel')}</Button>
        </DialogClose>
        <Button type="submit" variant="primary" disabled={busy || (!known && name.trim() === '')}>
          {t('waiting.dialog.confirm')}
        </Button>
      </div>
    </form>
  );
}
