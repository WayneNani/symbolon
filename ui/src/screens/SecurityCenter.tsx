import { useCallback, type ReactNode } from 'react';
import { useBackend } from '../backend/context';
import {
  errorCode,
  type AlertDecision,
  type DeviceKind,
  type SecurityAlert,
  type SecurityReport,
  type SecurityProblem,
} from '../backend/types';
import { ErrorState, LoadingState } from '../components/common';
import { Icon, type IconName } from '../components/icons';
import { useToast } from '../components/toast';
import { Badge, type Tone } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { useI18n } from '../i18n';
import { cn } from '../lib/cn';
import { useAsync } from '../lib/useAsync';
import { useNow } from '../lib/useNow';

const deviceIcon: Record<DeviceKind, IconName> = {
  desktop: 'monitor',
  phone: 'phone',
  'security-key': 'key',
  'synced-passkey': 'key',
};

const problemTone: Record<SecurityProblem, Tone> = { exposed: 'bad', reused: 'warn', weak: 'warn' };

export interface SecurityCenterProps {
  onOpenItem: (itemId: string) => void;
  /** Called after an alert was resolved (the sidebar badge changes). */
  onChanged: () => void;
}

/** Devices, passkeys, recovery codes and warnings. All numbers come from the backend (AP 2.8 computes them). */
export function SecurityCenter({ onOpenItem, onChanged }: SecurityCenterProps) {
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

function Report({ report, onOpenItem, onResolved }: { report: SecurityReport; onOpenItem: (id: string) => void; onResolved: () => void }) {
  const { t, relative } = useI18n();
  const now = useNow();
  return (
    <>
      {report.alerts.map((alert) => (
        <AlertBanner key={alert.id} alert={alert} onResolved={onResolved} />
      ))}
      <ul className="m-0 grid list-none grid-cols-[repeat(auto-fit,minmax(150px,1fr))] gap-3 p-0">
        <Kpi value={report.exposed} label={t('security.kpi.exposed')} tone="text-bad" />
        <Kpi value={report.reused} label={t('security.kpi.reused')} tone="text-warn" />
        <Kpi value={report.weak} label={t('security.kpi.weak')} tone="text-warn" />
        <Kpi value={report.passkeyCapable} label={t('security.kpi.passkeys')} tone="text-accent" />
        <Kpi
          value={t('security.kpi.recoveryValue', report.recoveryCodes)}
          label={t('security.kpi.recovery')}
          tone="text-ink"
        />
      </ul>
      <Card title={t('security.findings')}>
        {report.findings.length === 0 ? (
          <p className="m-0 text-sm text-muted">{t('security.findings.empty')}</p>
        ) : (
          <ul className="m-0 list-none p-0">
            {report.findings.map((finding) => (
              <SmallRow key={`${finding.itemId}-${finding.problem}`}>
                <Badge tone={problemTone[finding.problem]}>{t(`security.problem.${finding.problem}`)}</Badge>
                <b className="min-w-0 flex-1 truncate">{finding.title}</b>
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
            ))}
          </ul>
        )}
      </Card>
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
                  <span className="min-w-0 flex-1">{t(`security.event.${event.kind}`, { subject: event.subject })}</span>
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

function AlertBanner({ alert, onResolved }: { alert: SecurityAlert; onResolved: () => void }) {
  const { t, relative } = useI18n();
  const backend = useBackend();
  const notify = useToast();
  const now = useNow();
  const resolve = (decision: AlertDecision) => {
    backend.resolveAlert(alert.id, decision).then(onResolved, (error: unknown) => {
      notify(t(`error.${errorCode(error)}`));
    });
  };
  return (
    <div role="alert" className="flex flex-wrap items-center gap-2.5 rounded-[10px] bg-bad-soft px-3 py-2.5 text-[13px] text-bad">
      <Icon name="alert" />
      <p className="m-0 min-w-0 flex-1 font-semibold">
        {t(`security.alert.${alert.kind}`, { name: alert.name, when: relative(alert.at, now) })}
      </p>
      <Button
        size="sm"
        onClick={() => {
          resolve('confirm');
        }}
      >
        {t('security.alert.confirm')}
      </Button>
      <Button
        size="sm"
        variant="danger"
        onClick={() => {
          resolve('reject');
        }}
      >
        {t('security.alert.reject')}
      </Button>
    </div>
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
