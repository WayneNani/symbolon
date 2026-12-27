import { useId } from 'react';
import type { VaultRole } from '../backend/sharing-types';
import { useI18n, type I18n } from '../i18n';
import { TextField } from './formdialog';
import { Label, Select } from './ui/input';

const DAY = 86_400_000;
const DAYS = [1, 7, 30] as const;
/** The longest grant for a time (spec/15 TG-1). */
const MAX_DAYS = 365;

/** When an access ends: never, after some days, at the time that was asked for, or at one the user picks. */
export interface End {
  kind: 'none' | 'asked' | 'date' | `${(typeof DAYS)[number]}`;
  /** Local date and time for kind "date". */
  date: string;
}

export const NO_END: End = { kind: 'none', date: '' };

/** The end as the backend takes it: an ISO time, "" for none; null while no usable time is picked. */
export function endTime({ kind, date }: End, asked: string | null, now: number): string | null {
  switch (kind) {
    case 'none':
      return '';
    case 'asked':
      return asked;
    case 'date': {
      const at = Date.parse(date);
      return at > now && at <= now + MAX_DAYS * DAY ? new Date(at).toISOString() : null;
    }
    default:
      return new Date(now + Number(kind) * DAY).toISOString();
  }
}

/** How long an access lasts. asked: the end of the request that is answered. */
export function EndField({ value, asked = null, onChange }: { value: End; asked?: string | null; onChange: (end: End) => void }) {
  const { t, tp, dateTime } = useI18n();
  const id = useId();
  return (
    <>
      <div className="flex flex-col gap-1">
        <Label htmlFor={id}>{t('access.end')}</Label>
        <Select
          id={id}
          value={value.kind}
          aria-describedby={`${id}-hint`}
          onChange={(event) => {
            onChange({ ...value, kind: event.target.value as End['kind'] });
          }}
        >
          {asked !== null && <option value="asked">{t('sharing.until', { date: dateTime(asked) })}</option>}
          <option value="none">{t('access.end.none')}</option>
          {DAYS.map((days) => (
            <option key={days} value={days}>
              {tp('access.days', days)}
            </option>
          ))}
          <option value="date">{t('access.end.date')}</option>
        </Select>
        {value.kind !== 'none' && (
          <p id={`${id}-hint`} className="m-0 text-xs text-muted">
            {t(value.kind === 'date' ? 'access.end.date.hint' : 'access.end.hint')}
          </p>
        )}
      </div>
      {value.kind === 'date' && (
        <TextField
          label={t('access.end.at')}
          type="datetime-local"
          value={value.date}
          onChange={(date) => {
            onChange({ kind: 'date', date });
          }}
        />
      )}
    </>
  );
}

/** What somebody may do in the vault. */
export function RoleField({ roles, value, onChange }: { roles: readonly VaultRole[]; value: VaultRole; onChange: (role: VaultRole) => void }) {
  const { t } = useI18n();
  const id = useId();
  return (
    <div className="flex flex-col gap-1">
      <Label htmlFor={id}>{t('sharing.add.role')}</Label>
      <Select
        id={id}
        value={value}
        aria-describedby={`${id}-hint`}
        onChange={(event) => {
          onChange(event.target.value as VaultRole);
        }}
      >
        {roles.map((r) => (
          <option key={r} value={r}>
            {t(`sharing.role.${r}`)}
          </option>
        ))}
      </Select>
      <p id={`${id}-hint`} className="m-0 text-xs text-muted">
        {t(`sharing.role.${value}.hint`)}
      </p>
    </div>
  );
}

/** A length of time in the largest unit that names it exactly; another client may have set one no field here offers. */
export function span(seconds: number, { t, tp }: I18n): string {
  if (seconds === 0) {
    return t('access.span.none');
  }
  if (seconds % 86_400 === 0) {
    return tp('access.days', seconds / 86_400);
  }
  return seconds % 3600 === 0 ? tp('access.hours', seconds / 3600) : tp('access.minutes', Math.ceil(seconds / 60));
}

/** One of some lengths of time, in seconds. */
export function SpanField({ label, options, value, onChange }: {
  label: string;
  options: readonly number[];
  value: number;
  onChange: (seconds: number) => void;
}) {
  const i18n = useI18n();
  const id = useId();
  return (
    <div className="flex flex-col gap-1">
      <Label htmlFor={id}>{label}</Label>
      <Select
        id={id}
        value={value}
        onChange={(event) => {
          onChange(Number(event.target.value));
        }}
      >
        {options.map((seconds) => (
          <option key={seconds} value={seconds}>
            {span(seconds, i18n)}
          </option>
        ))}
      </Select>
    </div>
  );
}
