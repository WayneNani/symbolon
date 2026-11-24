import { useCallback, useState, type ReactNode } from 'react';
import { useBackend } from '../backend/context';
import type {
  CreatedLink,
  LinksBackend,
  RequestInboxView,
  RequestLinkView,
  ShareLinkView,
  SubmissionView,
} from '../backend/links-types';
import type { VaultSummary } from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { ConfirmDialog, type ConfirmRequest } from '../components/confirm';
import { useFailure, useToast } from '../components/toast';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Dialog, DialogClose, DialogContent } from '../components/ui/dialog';
import { Input, Label, Select, Textarea } from '../components/ui/input';
import { useI18n, type MessageKey } from '../i18n';
import { useAsync } from '../lib/useAsync';
import { useNow } from '../lib/useNow';
import { useReveal } from '../lib/useReveal';

/** Lifetimes the link dialogs offer, in hours (the backend allows 1 … 720). */
export const LINK_HOURS = [1, 24, 168, 720] as const;

/** The "Anfragen und Links" view of the sidebar, shown where the backend has links. */
export function LinksSection({ vaults, onChanged }: { vaults: VaultSummary[]; onChanged: () => void }) {
  const links = useBackend().links;
  if (links === undefined) {
    return null;
  }
  return <LinksView links={links} vaults={vaults} onChanged={onChanged} />;
}

/** The toast after a link was created: it went to the clipboard, never to the UI. */
export function useLinkCopied(): (created: CreatedLink) => void {
  const { t, date } = useI18n();
  const notify = useToast();
  return useCallback(
    (created: CreatedLink) => {
      notify(t('links.copied', { date: date(created.expiresAt), seconds: created.clearsAfterSeconds }));
    },
    [notify, t, date],
  );
}

/** Request inbox, request links and share links (spec/18, spec/08; OI-170). */
export function LinksView({ links, vaults, onChanged }: { links: LinksBackend; vaults: VaultSummary[]; onChanged: () => void }) {
  const { t } = useI18n();
  const [creating, setCreating] = useState(false);
  const [generation, setGeneration] = useState(0);
  const changed = () => {
    setGeneration((n) => n + 1);
    onChanged();
  };
  return (
    <section aria-labelledby="links-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <div>
        <h2 id="links-heading" className="m-0 text-xl font-semibold">
          {t('links.title')}
        </h2>
        <p className="m-0 text-sm text-muted">{t('links.hint')}</p>
      </div>
      <Card title={t('links.inbox')}>
        <Inbox key={`inbox-${String(generation)}`} links={links} onChanged={changed} />
      </Card>
      <Card
        title={t('links.requests')}
        action={
          <Button
            size="sm"
            onClick={() => {
              setCreating(true);
            }}
          >
            {t('links.requests.new')}
          </Button>
        }
      >
        <RequestLinks key={`requests-${String(generation)}`} links={links} onChanged={changed} />
      </Card>
      <Card title={t('links.shares')}>
        <ShareLinks key={`shares-${String(generation)}`} links={links} onChanged={changed} />
      </Card>
      <RequestLinkDialog
        open={creating}
        links={links}
        vaults={vaults.filter((v) => v.writable)}
        onClose={() => {
          setCreating(false);
        }}
        onCreated={() => {
          setCreating(false);
          changed();
        }}
      />
    </section>
  );
}

function Card({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-line bg-panel px-4 py-3">
      <div className="mb-2 flex items-center justify-between gap-2">
        <h3 className="m-0 text-sm font-semibold">{title}</h3>
        {action}
      </div>
      {children}
    </section>
  );
}

function Inbox({ links, onChanged }: { links: LinksBackend; onChanged: () => void }) {
  const { t } = useI18n();
  const load = useCallback(() => links.getRequestInbox(), [links]);
  const { state, reload } = useAsync(load);
  if (state.status === 'loading') {
    return <LoadingState />;
  }
  if (state.status === 'error') {
    return <ErrorState code={state.code} onRetry={reload} />;
  }
  if (state.data.length === 0) {
    return <p className="m-0 text-sm text-muted">{t('links.inbox.empty')}</p>;
  }
  return (
    <div className="flex flex-col gap-3">
      <p className="m-0 text-xs text-warn">{t('links.inbox.unconfirmed')}</p>
      {state.data.map((request) => (
        <InboxRequest key={request.requestId} links={links} request={request} onChanged={onChanged} />
      ))}
    </div>
  );
}

function InboxRequest({ links, request, onChanged }: { links: LinksBackend; request: RequestInboxView; onChanged: () => void }) {
  const { t } = useI18n();
  return (
    <div>
      <h4 className="m-0 text-sm font-medium">
        {t('links.inbox.request', { purpose: request.purpose, vault: request.vaultName ?? t('links.inbox.unknownVault') })}
      </h4>
      {!request.writable && <p className="m-0 text-xs text-muted">{t('links.inbox.readOnly')}</p>}
      <ul className="m-0 flex list-none flex-col gap-2 p-0">
        {request.submissions.map((s) => (
          <Submission key={s.seq} links={links} request={request} submission={s} onChanged={onChanged} />
        ))}
      </ul>
    </div>
  );
}

function Submission({
  links,
  request,
  submission,
  onChanged,
}: {
  links: LinksBackend;
  request: RequestInboxView;
  submission: SubmissionView;
  onChanged: () => void;
}) {
  const { t, relative } = useI18n();
  const now = useNow();
  const notify = useToast();
  const fail = useFailure();
  const reveal = useReveal();
  const [confirm, setConfirm] = useState<ConfirmRequest | null>(null);
  const [accepting, setAccepting] = useState(false);
  const id = `${request.requestId}-${String(submission.seq)}`;

  const discard = () => {
    setConfirm({
      title: t('links.inbox.discard.title'),
      body: t('links.inbox.discard.body'),
      confirm: t('links.inbox.discard'),
      onConfirm: () => {
        setConfirm(null);
        links.discardSubmission(request.requestId, submission.seq).then(() => {
          notify(t('links.inbox.discarded'));
          onChanged();
        }, fail);
      },
    });
  };

  return (
    <li aria-labelledby={`${id}-title`} className="rounded-lg border border-line bg-page px-3 py-2 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span id={`${id}-title`} className="font-medium">
          {t('links.inbox.number', { seq: submission.seq })}
        </span>
        <span className="text-xs text-muted">{t('links.inbox.received', { when: relative(submission.receivedAt, now) })}</span>
        {submission.duplicateOf !== null && <Badge tone="warn">{t('links.inbox.duplicate', { seq: submission.duplicateOf })}</Badge>}
        {submission.damaged && <Badge tone="bad">{t('links.inbox.damaged')}</Badge>}
      </div>
      {submission.fields.length > 0 && (
        <ul className="m-0 mt-1 grid list-none grid-cols-[max-content_1fr_auto] items-center gap-x-3 gap-y-1 p-0">
          {submission.fields.map((f, index) => {
            const key = `${id}-${String(index)}`;
            const shown = reveal.values.get(key);
            return (
              <li key={key} className="contents">
                <span className="text-xs text-muted">{f.name}</span>
                <span className="font-mono break-all whitespace-pre-wrap">{f.concealed ? (shown ?? <Mask />) : f.value}</span>
                <span>
                  {f.concealed && (
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={shown === undefined ? t('links.inbox.showLabel', { name: f.name }) : undefined}
                      onClick={() => {
                        if (shown !== undefined) {
                          reveal.hide(key);
                          return;
                        }
                        links.revealSubmissionValue(request.requestId, submission.seq, index).then((value) => {
                          reveal.show(key, value);
                        }, fail);
                      }}
                    >
                      {shown === undefined ? t('links.inbox.show') : t('links.inbox.hide')}
                    </Button>
                  )}
                </span>
              </li>
            );
          })}
        </ul>
      )}
      <div className="mt-2 flex justify-end gap-2">
        <Button size="sm" variant="danger" onClick={discard}>
          {t('links.inbox.discard')}
        </Button>
        {request.writable && !submission.damaged && (
          <Button
            size="sm"
            variant="primary"
            onClick={() => {
              setAccepting(true);
            }}
          >
            {t('links.inbox.accept')}
          </Button>
        )}
      </div>
      <AcceptDialog
        open={accepting}
        request={request}
        onClose={() => {
          setAccepting(false);
        }}
        onAccept={(title) => {
          setAccepting(false);
          links.acceptSubmission(request.requestId, submission.seq, title).then(() => {
            notify(t('links.inbox.accepted'));
            onChanged();
          }, fail);
        }}
      />
      <ConfirmDialog
        request={confirm}
        onCancel={() => {
          setConfirm(null);
        }}
      />
    </li>
  );
}

function Mask() {
  const { t } = useI18n();
  return (
    <>
      <span aria-hidden="true">••••••••••••</span>
      <span className="sr-only">{t('links.inbox.hidden')}</span>
    </>
  );
}

function AcceptDialog({
  open,
  request,
  onClose,
  onAccept,
}: {
  open: boolean;
  request: RequestInboxView;
  onClose: () => void;
  onAccept: (title: string | null) => void;
}) {
  const { t } = useI18n();
  const [title, setTitle] = useState(request.purpose);
  return (
    <Dialog open={open} onOpenChange={onClose}>
      {open && (
        <DialogContent
          title={t('links.inbox.accept.title')}
          description={t('links.inbox.accept.body', { vault: request.vaultName ?? t('links.inbox.unknownVault') })}
          className="w-[min(440px,calc(100vw-32px))]"
        >
          <form
            className="flex flex-col gap-3 px-[18px] py-3"
            onSubmit={(event) => {
              event.preventDefault();
              onAccept(title.trim() === '' ? null : title);
            }}
          >
            <Label className="flex flex-col gap-1">
              {t('links.inbox.accept.name')}
              <Input
                value={title}
                onChange={(event) => {
                  setTitle(event.target.value);
                }}
              />
            </Label>
            <div className="flex justify-end gap-2">
              <DialogClose asChild>
                <Button>{t('links.cancel')}</Button>
              </DialogClose>
              <Button type="submit" variant="primary">
                {t('links.inbox.accept')}
              </Button>
            </div>
          </form>
        </DialogContent>
      )}
    </Dialog>
  );
}

/** A revoke button with its confirmation. */
function Revoke({ onRevoke }: { onRevoke: () => Promise<void> }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [confirm, setConfirm] = useState<ConfirmRequest | null>(null);
  return (
    <>
      <Button
        size="sm"
        onClick={() => {
          setConfirm({
            title: t('links.revoke.title'),
            body: t('links.revoke.body'),
            confirm: t('links.revoke'),
            onConfirm: () => {
              setConfirm(null);
              onRevoke().then(() => {
                notify(t('links.revoked'));
              }, fail);
            },
          });
        }}
      >
        {t('links.revoke')}
      </Button>
      <ConfirmDialog
        request={confirm}
        onCancel={() => {
          setConfirm(null);
        }}
      />
    </>
  );
}

function stateLabel(t: (key: MessageKey) => string, state: string): string {
  return t(`links.state.${state}` as MessageKey);
}

function RequestLinks({ links, onChanged }: { links: LinksBackend; onChanged: () => void }) {
  const { t, date } = useI18n();
  const load = useCallback(() => links.listRequestLinks(), [links]);
  const { state, reload } = useAsync(load);
  if (state.status === 'loading') {
    return <LoadingState />;
  }
  if (state.status === 'error') {
    return <ErrorState code={state.code} onRetry={reload} />;
  }
  if (state.data.length === 0) {
    return <p className="m-0 text-sm text-muted">{t('links.requests.empty')}</p>;
  }
  return (
    <ul className="m-0 flex list-none flex-col gap-2 p-0">
      {state.data.map((l: RequestLinkView) => (
        <li key={l.id} className="flex items-center gap-3 text-sm">
          <div className="min-w-0 flex-1">
            <div className="font-medium break-words">{l.purpose ?? t('links.requests.unreadable')}</div>
            <div className="text-xs text-muted">
              {stateLabel(t, l.state)} · {t('links.expires', { date: date(l.expiresAt) })} ·{' '}
              {t('links.requests.counts', { submissions: l.submissions, max: l.maxSubmissions, pending: l.pending, failed: l.failed })}
            </div>
          </div>
          {l.state === 'active' && <Revoke onRevoke={() => links.revokeRequestLink(l.id).then(onChanged)} />}
        </li>
      ))}
    </ul>
  );
}

function ShareLinks({ links, onChanged }: { links: LinksBackend; onChanged: () => void }) {
  const { t, date, relative } = useI18n();
  const now = useNow();
  const load = useCallback(() => links.listShareLinks(), [links]);
  const { state, reload } = useAsync(load);
  if (state.status === 'loading') {
    return <LoadingState />;
  }
  if (state.status === 'error') {
    return <ErrorState code={state.code} onRetry={reload} />;
  }
  if (state.data.length === 0) {
    return <p className="m-0 text-sm text-muted">{t('links.shares.empty')}</p>;
  }
  return (
    <ul className="m-0 flex list-none flex-col gap-2 p-0">
      {state.data.map((l: ShareLinkView) => (
        <li key={l.id} className="flex items-center gap-3 text-sm">
          <div className="min-w-0 flex-1 text-xs text-muted">
            <div className="text-sm font-medium text-ink">{stateLabel(t, l.state)}</div>
            {t('links.expires', { date: date(l.expiresAt) })} ·{' '}
            {t('links.shares.counts', { views: l.views, max: l.maxViews, failed: l.failed })}
            {l.lastViewAt !== null && <> · {t('links.shares.lastView', { when: relative(l.lastViewAt, now) })}</>}
          </div>
          {l.state === 'active' && <Revoke onRevoke={() => links.revokeShareLink(l.id).then(onChanged)} />}
        </li>
      ))}
    </ul>
  );
}

/** The lifetime select of both link dialogs. */
export function LifetimeSelect({ value, onChange }: { value: number; onChange: (hours: number) => void }) {
  const { t } = useI18n();
  return (
    <Label className="flex flex-col gap-1">
      {t('links.expiresIn')}
      <Select
        value={value}
        onChange={(event) => {
          onChange(Number(event.target.value));
        }}
      >
        {LINK_HOURS.map((h) => (
          <option key={h} value={h}>
            {t(`links.hours.${String(h)}` as MessageKey)}
          </option>
        ))}
      </Select>
    </Label>
  );
}

/** Parses the field lines of a new request: one name per line, a trailing "*" conceals the value. */
export function parseFields(text: string): { name: string; concealed: boolean }[] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && line !== '*')
    .map((line) => (line.endsWith('*') ? { name: line.slice(0, -1).trim(), concealed: true } : { name: line, concealed: false }));
}

function RequestLinkDialog({
  open,
  links,
  vaults,
  onClose,
  onCreated,
}: {
  open: boolean;
  links: LinksBackend;
  vaults: VaultSummary[];
  onClose: () => void;
  onCreated: () => void;
}) {
  const { t } = useI18n();
  const copied = useLinkCopied();
  const fail = useFailure();
  const [purpose, setPurpose] = useState('');
  const [fields, setFields] = useState('Geheimnis*');
  const [vaultId, setVaultId] = useState(vaults[0]?.id ?? '');
  const [hours, setHours] = useState(168);
  const [max, setMax] = useState(1);
  const [busy, setBusy] = useState(false);
  return (
    <Dialog open={open} onOpenChange={onClose}>
      {open && (
        <DialogContent title={t('links.request.title')} description={t('links.request.description')}>
          <form
            className="flex flex-col gap-3 overflow-y-auto px-[18px] py-3"
            onSubmit={(event) => {
              event.preventDefault();
              const password = (event.currentTarget.elements.namedItem('password') as HTMLInputElement).value;
              setBusy(true);
              links
                .createRequestLink({
                  purpose,
                  fields: parseFields(fields),
                  vaultId,
                  expiresHours: hours,
                  maxSubmissions: max,
                  password: password === '' ? null : password,
                })
                .then(
                  (created) => {
                    copied(created);
                    onCreated();
                  },
                  (error: unknown) => {
                    fail(error);
                  },
                )
                .finally(() => {
                  setBusy(false);
                });
            }}
          >
            <Label className="flex flex-col gap-1">
              {t('links.request.purpose')}
              <Input
                required
                value={purpose}
                onChange={(event) => {
                  setPurpose(event.target.value);
                }}
              />
            </Label>
            <Label className="flex flex-col gap-1">
              {t('links.request.fields')}
              <Textarea
                value={fields}
                onChange={(event) => {
                  setFields(event.target.value);
                }}
              />
            </Label>
            <Label className="flex flex-col gap-1">
              {t('links.request.vault')}
              <Select
                value={vaultId}
                onChange={(event) => {
                  setVaultId(event.target.value);
                }}
              >
                {vaults.map((v) => (
                  <option key={v.id} value={v.id}>
                    {v.name}
                  </option>
                ))}
              </Select>
            </Label>
            <LifetimeSelect value={hours} onChange={setHours} />
            <Label className="flex flex-col gap-1">
              {t('links.request.max')}
              <Input
                type="number"
                min={1}
                max={10}
                value={max}
                onChange={(event) => {
                  setMax(Number(event.target.value));
                }}
              />
            </Label>
            <Label className="flex flex-col gap-1">
              {t('links.password')}
              <Input name="password" type="password" autoComplete="off" />
            </Label>
            <div className="flex justify-end gap-2">
              <DialogClose asChild>
                <Button>{t('links.cancel')}</Button>
              </DialogClose>
              <Button type="submit" variant="primary" disabled={busy}>
                {t('links.create')}
              </Button>
            </div>
          </form>
        </DialogContent>
      )}
    </Dialog>
  );
}
