import type { ReactNode } from 'react';
import { ACCENT_COLORS, type AccentColor, type BackendErrorCode } from '../backend/types';
import { useI18n } from '../i18n';
import { cn } from '../lib/cn';
import { Icon, type IconName } from './icons';
import { Button } from './ui/button';

const toneClass: Record<AccentColor, string> = {
  blue: 'bg-tone-blue',
  orange: 'bg-tone-orange',
  purple: 'bg-tone-purple',
  green: 'bg-tone-green',
  yellow: 'bg-tone-yellow',
  teal: 'bg-tone-teal',
  red: 'bg-tone-red',
  gray: 'bg-tone-gray',
};

/** A stable colour for a title, for the letter avatar (shown where an item has no website icon, spec/19 IC-12). */
export function toneFor(title: string): AccentColor {
  let hash = 0;
  for (const char of title) {
    hash = (hash * 31 + char.charCodeAt(0)) % 9973;
  }
  return ACCENT_COLORS[hash % ACCENT_COLORS.length] as AccentColor;
}

export function Avatar({ title, size = 'md' }: { title: string; size?: 'sm' | 'md' | 'lg' }) {
  const sizes = { sm: 'size-[22px] rounded-md text-[11px]', md: 'size-[34px] rounded-[9px] text-sm', lg: 'size-12 rounded-xl text-xl' };
  return (
    <span
      aria-hidden="true"
      className={cn('grid flex-none place-items-center font-bold text-white', toneClass[toneFor(title)], sizes[size])}
    >
      {Array.from(title.trim())[0]?.toLocaleUpperCase() ?? '?'}
    </span>
  );
}

export function VaultDot({ color }: { color: AccentColor }) {
  return <span aria-hidden="true" className={cn('size-2 flex-none rounded-[3px]', toneClass[color])} />;
}

export function EmptyState({
  icon,
  title,
  body,
  children,
}: {
  icon: IconName;
  title: string;
  body: string;
  children?: ReactNode;
}) {
  return (
    <div className="m-auto flex max-w-xs flex-col items-center gap-2 p-6 text-center">
      <Icon name={icon} className="size-8 text-faint" />
      <h2 className="m-0 text-base font-semibold">{title}</h2>
      <p className="m-0 text-sm text-muted">{body}</p>
      {children}
    </div>
  );
}

export function ErrorState({ code, onRetry }: { code: BackendErrorCode; onRetry: () => void }) {
  const { t } = useI18n();
  if (code === 'not-offered') {
    return <p className="m-0 text-sm text-muted">{t('error.not-offered')}</p>; // nothing broke, and trying again changes nothing
  }
  return (
    <div role="alert" className="m-auto flex max-w-sm flex-col items-center gap-2 p-6 text-center">
      <Icon name="alert" className="size-8 text-bad" />
      <h2 className="m-0 text-base font-semibold">{t('error.title')}</h2>
      <p className="m-0 text-sm text-muted">{t(`error.${code}`)}</p>
      <Button onClick={onRetry}>{t('error.retry')}</Button>
    </div>
  );
}

/** Something runs and the user waits: a turning ring and what it is. */
export function Working({ text, className }: { text: string; className?: string }) {
  return (
    <p role="status" className={cn('m-0 flex flex-col items-center gap-3 text-sm text-muted', className)}>
      <span
        aria-hidden="true"
        className="size-8 rounded-full border-3 border-accent-soft border-t-accent motion-safe:animate-spin"
      />
      {text}
    </p>
  );
}

export function LoadingState() {
  const { t } = useI18n();
  return <Working text={t('app.loading')} className="m-auto p-6" />;
}
