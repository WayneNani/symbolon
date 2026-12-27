import { useCallback, useId, useState } from 'react';
import { useBackend } from '../backend/context';
import type { SharingBackend } from '../backend/sharing-types';
import { errorCode } from '../backend/types';
import { useFailure, useToast } from '../components/toast';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { Input, Label, Select } from '../components/ui/input';
import { useI18n } from '../i18n';
import { cn } from '../lib/cn';
import { useAsync } from '../lib/useAsync';

const KINDS = ['shared', 'secrets'] as const;

/** Creates a vault (spec/05 VL-1): for items or for programs, owned by the account or by an org it administers. */
export function NewVaultDialog({ sharing, open, onClose, onCreated }: {
  sharing: SharingBackend;
  open: boolean;
  onClose: () => void;
  onCreated: (vaultId: string) => void;
}) {
  const { t } = useI18n();
  return (
    <Dialog open={open} onOpenChange={onClose}>
      {open && (
        <DialogContent title={t('vault.new')} description={t('vault.new.body')} className="w-[min(460px,calc(100vw-32px))]">
          <NewVaultForm sharing={sharing} onCreated={onCreated} />
        </DialogContent>
      )}
    </Dialog>
  );
}

function NewVaultForm({ sharing, onCreated }: { sharing: SharingBackend; onCreated: (vaultId: string) => void }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const id = useId();
  const admin = useBackend().admin;
  const orgs = useAsync(useCallback(() => admin?.listOrgs() ?? Promise.resolve([]), [admin])).state;
  const [name, setName] = useState('');
  const [kind, setKind] = useState<(typeof KINDS)[number]>('shared');
  const [org, setOrg] = useState('');
  const [problem, setProblem] = useState<'vault.new.invalid' | 'vault.new.refused' | null>(null);
  const [busy, setBusy] = useState(false);
  const owners = kind === 'shared' && orgs.status === 'ok' ? orgs.data : [];

  return (
    <form
      noValidate
      className="flex flex-col gap-3 overflow-y-auto px-[18px] py-4 text-sm"
      onSubmit={(event) => {
        event.preventDefault();
        setBusy(true);
        const title = name.trim();
        sharing.createVault(title, kind, kind === 'shared' ? org : '').then(
          (vaultId) => {
            notify(t('vault.new.done', { name: title }));
            onCreated(vaultId);
          },
          (error: unknown) => {
            setBusy(false);
            const code = errorCode(error);
            if (code === 'name-taken') {
              setProblem('vault.new.invalid');
            } else if (code === 'invalid' && org !== '') {
              setProblem('vault.new.refused');
            } else {
              fail(error);
            }
          },
        );
      }}
    >
      <div className="flex flex-col gap-1">
        <Label htmlFor={`${id}-name`}>{t('vault.new.name')}</Label>
        <Input
          id={`${id}-name`}
          autoComplete="off"
          maxLength={64}
          value={name}
          onChange={(event) => {
            setName(event.target.value);
            setProblem(null);
          }}
        />
        {problem !== null && (
          <p role="alert" className="m-0 text-bad">
            {t(problem)}
          </p>
        )}
      </div>
      <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
        <legend className="mb-1 p-0 text-xs font-medium text-muted">{t('vault.new.kind')}</legend>
        {KINDS.map((k) => (
          <label key={k} className={cn('flex gap-2.5 rounded-xl border px-3 py-2', kind === k ? 'border-accent bg-accent-soft' : 'border-line')}>
            <input
              type="radio"
              name={`${id}-kind`}
              checked={kind === k}
              aria-describedby={`${id}-${k}`}
              onChange={() => {
                setKind(k);
                setProblem(null);
              }}
            />
            <span>
              <b>{t(`vault.new.${k}`)}</b>
              <span id={`${id}-${k}`} className="block text-xs text-muted">
                {t(`vault.new.${k}.hint`)}
              </span>
            </span>
          </label>
        ))}
      </fieldset>
      {owners.length > 0 && (
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-org`}>{t('vault.new.owner')}</Label>
          <Select
            id={`${id}-org`}
            value={org}
            onChange={(event) => {
              setOrg(event.target.value);
              setProblem(null);
            }}
          >
            <option value="">{t('vault.new.owner.me')}</option>
            {owners.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </Select>
          {org !== '' && <p className="m-0 text-xs text-muted">{t('vault.new.owner.hint')}</p>}
        </div>
      )}
      <div className="flex justify-end gap-2">
        <DialogClose asChild>
          <Button>{t('confirm.cancel')}</Button>
        </DialogClose>
        <Button type="submit" variant="primary" disabled={busy || name.trim() === ''}>
          {t('vault.new.create')}
        </Button>
      </div>
    </form>
  );
}
