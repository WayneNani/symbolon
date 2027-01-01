import { useCallback, useState, type ReactNode } from 'react';
import type { ContactsBackend, ContactView } from '../backend/contacts-types';
import { useBackend } from '../backend/context';
import type { EmergencyBackend, EmergencyRequest, EmergencyTrust } from '../backend/emergency-types';
import { ErrorState, LoadingState } from '../components/common';
import { useConfirm } from '../components/confirm';
import { FormDialog, TextField } from '../components/formdialog';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Label, Select } from '../components/ui/input';
import { useI18n } from '../i18n';
import { useRestart } from '../lib/restart';
import { useAsync } from '../lib/useAsync';
import { newPin, TpmFields, useTpm } from './TpmPin';

const WAIT_DAYS = [3, 7, 14, 30, 60, 90];
/** Nobody opens the account alone (spec/12 EA-2). */
const FEWEST = 2;

/** The emergency-access card of the settings, shown where the backend has it. */
export function EmergencySection() {
  const { emergency, contacts } = useBackend();
  if (emergency === undefined || contacts === undefined) {
    return null;
  }
  return <EmergencyCard emergency={emergency} contacts={contacts} />;
}

type OpenDialog = { kind: 'setup' } | { kind: 'approve' | 'open'; request: EmergencyRequest };

/**
 * Emergency access (spec/12): who can open this account together, for whom this account is a trustee, and the requests. Every
 * step that lets somebody into an account says what it does before.
 */
export function EmergencyCard({ emergency, contacts }: { emergency: EmergencyBackend; contacts: ContactsBackend }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const load = useCallback(() => emergency.getEmergency(), [emergency]);
  const { state, reload } = useAsync(load);
  const { ask, dialog } = useConfirm();
  const [open, setOpen] = useState<OpenDialog | null>(null);
  const restart = useRestart();

  const settle = (change: Promise<void>, text: string) => {
    change
      .then(() => {
        notify(text);
      }, fail)
      .finally(reload);
  };
  const close = () => {
    setOpen(null);
    reload();
  };
  const revoke = () => {
    ask({
      title: t('emergency.revoke.title'),
      body: t('emergency.revoke.body'),
      confirm: t('emergency.revoke.confirm'),
      onConfirm: () => {
        settle(emergency.revokeEmergency(), t('emergency.revoked'));
      },
    });
  };
  const request = (trust: EmergencyTrust) => {
    ask({
      title: t('emergency.request.title', { name: trust.name }),
      body: t('emergency.request.body', { name: trust.name, days: trust.waitDays }),
      confirm: t('emergency.request.confirm'),
      onConfirm: () => {
        settle(emergency.requestEmergency(trust.accountId), t('emergency.requested'));
      },
    });
  };
  const view = state.status === 'ok' ? state.data : null;
  const setup = view?.setup ?? null;

  return (
    <section aria-labelledby="emergency-heading" className="flex max-w-md flex-col gap-2 rounded-xl border border-line bg-panel px-4 py-3 text-sm">
      <h3 id="emergency-heading" className="m-0 text-sm font-semibold">
        {t('emergency.title')}
      </h3>
      <p className="m-0 text-xs text-muted">{t('emergency.hint')}</p>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {view !== null && setup === null && (
        <div>
          <Button
            size="sm"
            onClick={() => {
              setOpen({ kind: 'setup' });
            }}
          >
            {t('emergency.setup')}
          </Button>
        </div>
      )}
      {setup !== null && (
        <Row
          title={setup.trustees.join(', ')}
          hint={t('emergency.terms', { count: setup.threshold, total: setup.trustees.length, days: setup.waitDays })}
          warning={setup.ready ? null : t('emergency.unfinished.hint')}
        >
          {setup.ready ? (
            <Badge tone="ok">{t('emergency.ready')}</Badge>
          ) : (
            <Button
              size="sm"
              variant="primary"
              onClick={() => {
                settle(emergency.finishEmergency(), t('emergency.finished'));
              }}
            >
              {t('emergency.finish')}
            </Button>
          )}
          <Button size="sm" variant="danger" onClick={revoke}>
            {t('emergency.revoke')}
          </Button>
        </Row>
      )}
      {view !== null && view.requests.length > 0 && (
        <Group title={t('emergency.requests')}>
          {view.requests.map((r) => (
            <Request
              key={r.id}
              request={r}
              onDeny={revoke}
              onOpen={(kind) => {
                setOpen({ kind, request: r });
              }}
            />
          ))}
        </Group>
      )}
      {view !== null && view.trusts.length > 0 && (
        <Group title={t('emergency.trusts')}>
          {view.trusts.map((trust) => (
            <Row
              key={trust.accountId}
              title={trust.name}
              hint={
                trust.threshold === 0 ? t('emergency.trust.unchecked') : t('emergency.trust.terms', { count: trust.threshold, days: trust.waitDays })
              }
            >
              {trust.threshold > 0 && !view.requests.some((r) => r.state === 'mine' && r.ownerId === trust.accountId) && (
                <Button
                  size="sm"
                  aria-label={t('emergency.request.label', { name: trust.name })}
                  onClick={() => {
                    request(trust);
                  }}
                >
                  {t('emergency.request')}
                </Button>
              )}
            </Row>
          ))}
        </Group>
      )}
      {view?.incomplete === true && <p className="m-0 text-warn">{t('emergency.incomplete')}</p>}
      {dialog}
      {open?.kind === 'setup' && (
        <SetupDialog
          emergency={emergency}
          contacts={contacts}
          onClose={close}
          onDone={() => {
            notify(t('emergency.finished'));
            close();
          }}
        />
      )}
      {open?.kind === 'approve' && (
        <ApproveDialog
          emergency={emergency}
          request={open.request}
          onClose={close}
          onDone={() => {
            notify(t('emergency.approved'));
            close();
          }}
        />
      )}
      {open?.kind === 'open' && <OpenAccountDialog emergency={emergency} request={open.request} onClose={close} onDone={() => restart?.()} />}
    </section>
  );
}

function Group({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="flex flex-col">
      <h4 className="m-0 text-xs font-medium text-muted">{title}</h4>
      <ul className="m-0 list-none p-0">{children}</ul>
    </div>
  );
}

function Row({ title, hint, warning = null, children }: { title: string; hint: string; warning?: string | null; children?: ReactNode }) {
  return (
    <li className="flex list-none flex-wrap items-center gap-2 border-t border-line py-2 first:border-t-0">
      <div className="min-w-0 flex-1 basis-40">
        <b>{title}</b>
        <div className="text-xs text-muted">{hint}</div>
        {warning !== null && <div className="text-xs text-warn">{warning}</div>}
      </div>
      {children}
    </li>
  );
}

function Request({ request, onDeny, onOpen }: { request: EmergencyRequest; onDeny: () => void; onOpen: (kind: 'approve' | 'open') => void }) {
  const { t, date } = useI18n();
  const { state, owner, requester, shares, needed } = request;
  const others = t('emergency.others', { requester, owner });
  switch (state) {
    case 'own':
      return (
        <Row title={t('emergency.own', { requester })} hint={t('emergency.own.hint')}>
          <Button size="sm" variant="danger" onClick={onDeny}>
            {t('emergency.own.deny')}
          </Button>
        </Row>
      );
    case 'mine':
      return (
        <Row title={t('emergency.mine', { owner })} hint={t('emergency.mine.shares', { count: shares, needed })}>
          {shares >= needed ? (
            <Button
              size="sm"
              variant="primary"
              onClick={() => {
                onOpen('open');
              }}
            >
              {t('emergency.open')}
            </Button>
          ) : (
            <Badge>{t('emergency.waiting.badge')}</Badge>
          )}
        </Row>
      );
    case 'waiting':
      return (
        <Row title={others} hint={t('emergency.waiting', { date: date(request.releaseAt ?? '') })}>
          <Badge>{t('emergency.waiting.badge')}</Badge>
        </Row>
      );
    case 'ready':
      return (
        <Row title={others} hint={t('emergency.ready.hint')}>
          <Button
            size="sm"
            onClick={() => {
              onOpen('approve');
            }}
          >
            {t('emergency.approve')}
          </Button>
        </Row>
      );
    case 'released':
      return (
        <Row title={others} hint={t('emergency.released')}>
          <Badge tone="ok">{t('emergency.released.badge')}</Badge>
        </Row>
      );
    default:
      return <Row title={others} hint={t(`emergency.${state}`)} />;
  }
}

function SetupDialog({ emergency, contacts, onClose, onDone }: {
  emergency: EmergencyBackend;
  contacts: ContactsBackend;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const load = useCallback(() => contacts.listContacts(), [contacts]);
  const { state } = useAsync(load);
  const people: ContactView[] = state.status === 'ok' ? state.data.filter((c) => c.pin === 'verified') : [];
  const [chosen, setChosen] = useState<string[]>([]);
  const [wanted, setWanted] = useState(FEWEST);
  const [days, setDays] = useState(14);
  const total = Math.max(chosen.length, FEWEST);
  const threshold = Math.min(wanted, total);
  return (
    <FormDialog
      title={t('emergency.new.title')}
      description={t('emergency.new.body')}
      submit={t('emergency.new.submit')}
      ready={chosen.length >= FEWEST}
      send={() => emergency.setupEmergency(chosen, threshold, days).then(onDone)}
      onClose={onClose}
    >
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <p className="m-0 text-bad">{t(`error.${state.code}`)}</p>}
      {state.status === 'ok' && people.length < FEWEST && <p className="m-0 text-warn">{t('emergency.new.none')}</p>}
      {people.length >= FEWEST && (
        <>
          <fieldset className="m-0 flex flex-wrap gap-x-4 gap-y-1 border-0 p-0">
            <legend className="mb-1 p-0 text-xs font-medium text-muted">{t('emergency.new.people')}</legend>
            {people.map((c) => (
              <label key={c.accountId} className="flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={chosen.includes(c.accountId)}
                  onChange={(event) => {
                    setChosen(event.target.checked ? [...chosen, c.accountId] : chosen.filter((id) => id !== c.accountId));
                  }}
                />
                {c.name}
              </label>
            ))}
          </fieldset>
          <p className="m-0 text-xs text-muted">{t('emergency.new.missing')}</p>
          <div className="grid grid-cols-2 gap-3">
            <Label className="flex flex-col gap-1">
              {t('emergency.new.threshold')}
              <Select
                value={threshold}
                onChange={(event) => {
                  setWanted(Number(event.target.value));
                }}
              >
                {Array.from({ length: total - 1 }, (_, i) => i + FEWEST).map((n) => (
                  <option key={n} value={n}>
                    {t('emergency.new.of', { count: n, total })}
                  </option>
                ))}
              </Select>
            </Label>
            <Label className="flex flex-col gap-1">
              {t('emergency.new.wait')}
              <Select
                value={days}
                onChange={(event) => {
                  setDays(Number(event.target.value));
                }}
              >
                {WAIT_DAYS.map((n) => (
                  <option key={n} value={n}>
                    {t('emergency.new.days', { count: n })}
                  </option>
                ))}
              </Select>
            </Label>
          </div>
          <p className="m-0 text-xs text-muted">{t('emergency.new.wait.hint')}</p>
        </>
      )}
    </FormDialog>
  );
}

function ApproveDialog({ emergency, request, onClose, onDone }: {
  emergency: EmergencyBackend;
  request: EmergencyRequest;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t, date } = useI18n();
  const { owner, requester } = request;
  const [tried, setTried] = useState(false);
  return (
    <FormDialog
      title={t('emergency.approve.title', { requester })}
      description={t('emergency.approve.body', { requester, owner, date: date(request.seen ?? '') })}
      submit={t('emergency.approve.submit')}
      danger
      ready={tried}
      send={() => emergency.approveEmergency(request.id, request.hash).then(onDone)}
      explain={(code) => (code === 'changed' ? t('emergency.approve.changed') : null)}
      onClose={onClose}
    >
      <p className="m-0 text-warn">{t('emergency.approve.ask', { owner })}</p>
      <label className="flex items-center gap-2">
        <input
          type="checkbox"
          checked={tried}
          onChange={() => {
            setTried(!tried);
          }}
        />
        {t('emergency.approve.tried', { owner })}
      </label>
    </FormDialog>
  );
}

function OpenAccountDialog({ emergency, request, onClose, onDone }: {
  emergency: EmergencyBackend;
  request: EmergencyRequest;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const { owner } = request;
  const [handle, setHandle] = useState(owner);
  // The TPM keeps the key of the other account as well when it keeps the own one (07 KS-14g).
  const backend = useBackend();
  const { state } = useAsync(useCallback(() => backend.getSetup(), [backend]));
  const { tpm } = useTpm();
  const own = state.status === 'ok' && state.data.keyStore === 'tpm2' ? tpm : null;
  const [pin, setPin] = useState('');
  const [repeat, setRepeat] = useState('');
  const tpmPin = own === null ? null : newPin(own, pin, repeat);
  return (
    <FormDialog
      title={t('emergency.open.title', { owner })}
      description={t('emergency.open.body', { owner })}
      submit={t('emergency.open.submit')}
      ready={handle.trim() !== '' && (own === null || tpmPin !== null)}
      send={() => emergency.openEmergency(request.id, handle.trim(), tpmPin).then(onDone)}
      explain={(code) => (code === 'not-found' ? t('emergency.open.unknown', { owner }) : null)}
      onClose={onClose}
    >
      <TextField label={t('emergency.open.handle', { owner })} value={handle} onChange={setHandle} />
      {own !== null && <TpmFields tpm={own} pin={pin} onPin={setPin} repeat={repeat} onRepeat={setRepeat} />}
    </FormDialog>
  );
}
