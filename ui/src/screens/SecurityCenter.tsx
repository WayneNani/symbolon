import { useCallback, type ReactNode } from 'react';
import { useBackend } from '../backend/context';
import {
  type DeviceKind,
  type SecurityCategory,
  type SecurityEvent,
  type SecurityFinding,
  type SecurityHint,
  type SecurityProblem,
  type SecurityReport,
} from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { Icon, type IconName } from '../components/icons';
import { Badge, type Tone } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { useI18n, type I18n, type MessageKey } from '../i18n';
import { SignInPlaces } from './SignInPlaces';
import { TransparencySection } from './TransparencyCard';
import { cn } from '../lib/cn';
import { useAsync } from '../lib/useAsync';
import { useNow } from '../lib/useNow';

const deviceIcon: Record<DeviceKind, IconName> = {
  device: 'device',
  'security-key': 'key',
  'synced-passkey': 'key',
};

const categoryTone: Record<SecurityCategory, Tone> = {
  exposed: 'bad',
  reused: 'warn',
  weak: 'warn',
  old: 'neutral',
  'totp-available': 'accent',
  'passkey-available': 'accent',
  'one-way': 'warn',
  'weak-way': 'warn',
};

const PROBLEMS: readonly SecurityProblem[] = ['exposed', 'reused', 'weak'];
const HINTS: readonly SecurityHint[] = ['one-way', 'weak-way', 'old', 'totp-available', 'passkey-available'];

export interface SecurityCenterProps {
  /** The place of ways to sign in to show open. */
  place: string | null;
  onOpenItem: (itemId: string) => void;
  /** Called after an alert was resolved (the sidebar badge changes). */
  onChanged: () => void;
}

/**
 * Devices, passkeys, recovery codes, warnings and the password health of spec/10 (problems and hints with links to
 * the items). All numbers come from the backend, which computes them on the client; the UI computes nothing.
 */
export function SecurityCenter({ place, onOpenItem, onChanged }: SecurityCenterProps) {
  const { t } = useI18n();
  const backend = useBackend();
  const load = useCallback(() => backend.getSecurityReport(), [backend]);
  const { state, reload } = useAsync(load);
  return (
    <section aria-labelledby="security-heading" className="flex min-h-0 flex-col gap-3.5 overflow-y-auto bg-page px-[22px] py-[18px]">
      <h2 id="security-heading" className="m-0 text-xl font-semibold">
        {t('security.title')}
      </h2>
      {state.status === 'loading' && <LoadingState />}
      {state.status === 'error' && <ErrorState code={state.code} onRetry={reload} />}
      {state.status === 'ok' && (
        <Report
          report={state.data}
          place={place}
          onOpenItem={onOpenItem}
          onResolved={() => {
            reload();
            onChanged();
          }}
        />
      )}
    </section>
  );
}

function Report({
  report,
  place,
  onOpenItem,
  onResolved,
}: {
  report: SecurityReport;
  place: string | null;
  onOpenItem: (id: string) => void;
  onResolved: () => void;
}) {
  const { t, relative } = useI18n();
  const now = useNow();
  return (
    <>
      <ul aria-label={t('security.kpis')} className="m-0 grid list-none grid-cols-[repeat(auto-fit,minmax(150px,1fr))] gap-3 p-0">
        <Kpi value={report.exposed} label={t('security.kpi.exposed')} tone="text-bad" />
        <Kpi value={report.reused} label={t('security.kpi.reused')} tone="text-warn" />
        <Kpi value={report.weak} label={t('security.kpi.weak')} tone="text-warn" />
        <Kpi value={report.old} label={t('security.kpi.old')} tone="text-ink" />
        <Kpi value={report.oneWay} label={t('security.kpi.oneWay')} tone="text-warn" />
        <Kpi value={report.weakWay} label={t('security.kpi.weakWay')} tone="text-warn" />
        <Kpi value={report.passkeyCapable} label={t('security.kpi.passkeys')} tone="text-accent" />
        <Kpi value={report.totpCapable} label={t('security.kpi.totp')} tone="text-accent" />
        <Kpi
          value={t('security.kpi.recoveryValue', report.recoveryCodes)}
          label={t('security.kpi.recovery')}
          tone="text-ink"
        />
      </ul>
      <p className={cn('m-0 text-[13px]', report.breachCheck.status === 'incomplete' ? 'text-bad' : 'text-muted')}>
        {t(`security.breach.${report.breachCheck.status}`, {
          checked: report.breachCheck.checked,
          total: report.breachCheck.total,
        })}
      </p>
      <Card title={t('security.findings')}>
        <FindingGroups
          categories={PROBLEMS}
          findings={report.findings}
          empty={t('security.findings.empty')}
          onOpenItem={onOpenItem}
        />
      </Card>
      <Card title={t('security.hints')}>
        <FindingGroups categories={HINTS} findings={report.findings} empty={t('security.hints.empty')} onOpenItem={onOpenItem} />
      </Card>
      <Card title={t('places.title')}>
        <SignInPlaces place={place} onOpenItem={onOpenItem} onChanged={onResolved} />
      </Card>
      <TransparencySection onChanged={onResolved} />
      <div className="grid grid-cols-[repeat(auto-fit,minmax(300px,1fr))] gap-[22px]">
        <Card title={t('security.devices')}>
          <ul className="m-0 list-none p-0">
            {report.devices.map((device) => (
              <SmallRow key={device.id}>
                <Icon name={deviceIcon[device.kind]} className="text-muted" />
                <div className="min-w-0 flex-1">
                  <b>{device.name}</b>
                  <div className="text-[12.5px] text-muted">
                    {[
                      t(`security.storage.${device.keyStorage}`),
                      device.current ? t('security.device.current') : null,
                      device.lastSeen === null ? null : relative(device.lastSeen, now),
                    ]
                      .filter((part) => part !== null)
                      .join(' · ')}
                  </div>
                </div>
                <Badge tone={device.status === 'active' ? 'ok' : 'bad'}>{t(`security.device.${device.status}`)}</Badge>
              </SmallRow>
            ))}
          </ul>
        </Card>
        <Card title={t('security.events')}>
          {report.events.length === 0 ? (
            <p className="m-0 text-sm text-muted">{t('security.events.empty')}</p>
          ) : (
            <ul className="m-0 list-none p-0">
              {report.events.map((event) => (
                <SmallRow key={event.id}>
                  {event.isNew && <Badge tone="bad">{t('security.event.new')}</Badge>}
                  <span className="min-w-0 flex-1">{eventText(event, t)}</span>
                  <span className="text-xs whitespace-nowrap text-faint">{relative(event.at, now)}</span>
                </SmallRow>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}

/** The text of an entry of the security history (AL-11). */
function eventText(event: SecurityEvent, t: I18n['t']): string {
  const key = event.kind === 'add-authority' ? `security.event.add-authority.${event.authorityKind}` : `security.event.${event.kind}`;
  return t(key as MessageKey, { subject: event.subject });
}

/** The findings of some categories, one titled list per category that has any, each item with a link. */
function FindingGroups({
  categories,
  findings,
  empty,
  onOpenItem,
}: {
  categories: readonly SecurityCategory[];
  findings: SecurityFinding[];
  empty: string;
  onOpenItem: (id: string) => void;
}) {
  const { t } = useI18n();
  const groups = categories
    .map((category) => ({ category, list: findings.filter((f) => f.category === category) }))
    .filter((group) => group.list.length > 0);
  if (groups.length === 0) {
    return <p className="m-0 text-sm text-muted">{empty}</p>;
  }
  return (
    <>
      {groups.map(({ category, list }) => (
        <section key={category} aria-labelledby={`security-${category}`} className="mb-2 last:mb-0">
          <h4 id={`security-${category}`} className="m-0 mt-1 text-[13px] font-semibold text-muted">
            {t(`security.category.${category}`)} · {list.length}
          </h4>
          <ul className="m-0 list-none p-0">
            {list.map((finding) => (
              <FindingRow key={`${finding.itemId}-${category}`} finding={finding} onOpenItem={onOpenItem} />
            ))}
          </ul>
        </section>
      ))}
    </>
  );
}

function FindingRow({ finding, onOpenItem }: { finding: SecurityFinding; onOpenItem: (id: string) => void }) {
  const { t, tp } = useI18n();
  const detail =
    finding.category === 'exposed' || finding.category === 'reused' || finding.category === 'weak' || finding.category === 'old'
      ? tp(`security.detail.${finding.category}`, finding.detail)
      : t(`security.detail.${finding.category}`);
  return (
    <SmallRow>
      <Badge tone={categoryTone[finding.category]}>{t(`security.problem.${finding.category}`)}</Badge>
      <div className="min-w-0 flex-1">
        <b className="block truncate">{finding.title}</b>
        <div className="text-[12.5px] text-muted">{detail}</div>
      </div>
      <Button
        size="sm"
        aria-label={t('security.findingOpen', { title: finding.title })}
        onClick={() => {
          onOpenItem(finding.itemId);
        }}
      >
        {t('detail.open')}
      </Button>
    </SmallRow>
  );
}

function Kpi({ value, label, tone }: { value: number | string; label: string; tone: string }) {
  return (
    <li className="rounded-xl border border-line bg-panel px-3.5 py-3">
      <div className={cn('text-2xl font-bold', tone)}>{value}</div>
      <div className="text-[12.5px] text-muted">{label}</div>
    </li>
  );
}

function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-line bg-panel px-4 py-3.5">
      <h3 className="m-0 mb-2 text-sm font-semibold">{title}</h3>
      {children}
    </section>
  );
}

function SmallRow({ children }: { children: ReactNode }) {
  return <li className="flex items-center gap-2.5 border-b border-line py-2 last:border-b-0">{children}</li>;
}
