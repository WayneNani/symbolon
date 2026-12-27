import { useId, useState } from 'react';
import type { Responder, SharingBackend, VaultAccess, VaultRole } from '../backend/sharing-types';
import { RoleField, span, SpanField } from '../components/accessfields';
import { useConfirm } from '../components/confirm';
import { FormDialog } from '../components/formdialog';
import type { Removed } from '../components/removal';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Label, Select } from '../components/ui/input';
import { useI18n } from '../i18n';

const HOUR = 3600;
// Within the bounds of spec/15 BG-1: up to 3 days of waiting, 15 minutes to 7 days of access.
const WAITS = [0, HOUR / 4, HOUR, 4 * HOUR, 24 * HOUR, 72 * HOUR];
const DURATIONS = [HOUR, 4 * HOUR, 24 * HOUR, 72 * HOUR, 168 * HOUR];

/** In a vault of an org: who gets in without an admin in an emergency, and the id a member asks for access with (spec/15). */
export function EmergencyAccess({ sharing, vaultId, access, onChanged, onRemoved }: {
  sharing: SharingBackend;
  vaultId: string;
  access: VaultAccess;
  onChanged: () => void;
  onRemoved: (removed: Removed) => void;
}) {
  const i18n = useI18n();
  const { t } = i18n;
  const notify = useToast();
  const fail = useFailure();
  const [open, setOpen] = useState(false);
  const { ask, dialog } = useConfirm();
  const end = ({ accountId, name }: Responder) => {
    ask({
      title: t('access.emergency.end.title', { name }),
      body: t('access.emergency.end.body', { name }),
      confirm: t('access.emergency.end'),
      onConfirm: () => {
        sharing.endEmergencyAccess(vaultId, accountId).then((items) => {
          if (items.length > 0) {
            onRemoved({ name, items });
          } else {
            notify(t('access.emergency.end.done', { name }));
          }
        }, fail).finally(onChanged);
      },
    });
  };
  return (
    <>
      <div className="flex flex-col gap-1 rounded-xl border border-line bg-panel px-4 py-3">
        <div className="flex items-center gap-3">
          <div className="flex-1">
            <h3 className="m-0 text-sm font-semibold">{t('access.emergency')}</h3>
            {access.responders.length === 0 && <p className="m-0 text-xs text-muted">{t('access.emergency.none')}</p>}
          </div>
          {access.manage && (
            <Button
              disabled={access.machines > 0}
              onClick={() => {
                setOpen(true);
              }}
            >
              {t('access.emergency.setUp')}
            </Button>
          )}
        </div>
        <ul className="m-0 flex list-none flex-col p-0">
          {access.responders.map((r) => (
            <li key={r.accountId} className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-line py-2">
              <div className="min-w-0 flex-1">
                <b>{r.name}</b>
                <div className="text-xs text-muted">
                  {t('access.emergency.rule', { wait: span(r.wait, i18n), duration: span(r.duration, i18n) })}
                </div>
              </div>
              <Badge>{t(`sharing.role.${r.role}`)}</Badge>
              {access.manage && (
                <Button
                  size="sm"
                  variant="danger"
                  aria-label={t('access.emergency.end.label', { name: r.name })}
                  onClick={() => {
                    end(r);
                  }}
                >
                  {t('access.emergency.end')}
                </Button>
              )}
            </li>
          ))}
        </ul>
      </div>
      <div className="flex flex-col gap-1 rounded-xl border border-line bg-panel px-4 py-3">
        <h3 className="m-0 text-sm font-semibold">{t('access.id')}</h3>
        <p className="m-0 text-xs text-muted">{t('access.id.hint')}</p>
        <code className="text-xs break-all select-all">{vaultId}</code>
      </div>
      {open && (
        <SetUpDialog
          sharing={sharing}
          vaultId={vaultId}
          access={access}
          onClose={() => {
            setOpen(false);
          }}
          onDone={() => {
            setOpen(false);
            onChanged();
          }}
        />
      )}
      {dialog}
    </>
  );
}

function SetUpDialog({ sharing, vaultId, access, onClose, onDone }: {
  sharing: SharingBackend;
  vaultId: string;
  access: VaultAccess;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const notify = useToast();
  const id = useId();
  const [who, setWho] = useState('');
  const [role, setRole] = useState<VaultRole>('read');
  const [wait, setWait] = useState(HOUR);
  const [duration, setDuration] = useState(4 * HOUR);
  const people = access.candidates.filter((c) => access.responders.every((r) => r.accountId !== c.accountId));
  const person = people.find((c) => c.accountId === who);
  const name = person?.name ?? '';
  return (
    <FormDialog
      title={t('access.emergency.title')}
      description={t('access.emergency.body')}
      submit={t('access.emergency.submit')}
      ready={person !== undefined}
      send={() =>
        sharing.setUpEmergencyAccess(vaultId, who, role, wait, duration).then(() => {
          notify(t('access.emergency.done', { name }));
          onDone();
        })
      }
      explain={(code) => (code === 'invalid' ? t('access.emergency.refused') : null)}
      onClose={onClose}
    >
      <div className="flex flex-col gap-1">
        <Label htmlFor={id}>{t('access.emergency.who')}</Label>
        <Select
          id={id}
          value={who}
          onChange={(event) => {
            setWho(event.target.value);
          }}
        >
          <option value="">{t(people.length === 0 ? 'access.emergency.nobody' : 'sharing.add.choose')}</option>
          {people.map((c) => (
            <option key={c.accountId} value={c.accountId}>
              {c.name}
            </option>
          ))}
        </Select>
      </div>
      {person !== undefined && person.pin !== 'verified' && (
        <p className="m-0 rounded-lg bg-warn-soft px-3 py-2">{t('sharing.add.unverified', { name })}</p>
      )}
      <RoleField roles={['read', 'write']} value={role} onChange={setRole} />
      <SpanField label={t('access.emergency.wait')} options={WAITS} value={wait} onChange={setWait} />
      <SpanField label={t('access.emergency.duration')} options={DURATIONS} value={duration} onChange={setDuration} />
      {wait === 0 && <p className="m-0 rounded-lg bg-warn-soft px-3 py-2">{t('access.emergency.wait.none')}</p>}
    </FormDialog>
  );
}
