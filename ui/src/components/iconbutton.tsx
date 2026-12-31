import { useEffect, useState } from 'react';
import { useI18n } from '../i18n';
import { cn } from '../lib/cn';
import { Icon, type IconName } from './icons';
import { useFailure, useToast } from './toast';
import { Button, type ButtonProps } from './ui/button';

const tones = {
  plain: 'text-muted hover:bg-side hover:text-ink',
  bad: 'text-muted hover:bg-bad-soft hover:text-bad',
  on: 'bg-accent-soft text-accent',
  ok: 'bg-ok-soft text-ok',
} as const;

export interface IconButtonProps extends Omit<ButtonProps, 'children' | 'size' | 'variant' | 'className' | 'aria-label'> {
  icon: IconName;
  /** What the button does, with the name of what it acts on: read out, and shown at the pointer and at keyboard focus. */
  label: string;
  /** Shown instead of label. */
  tip?: string;
  tone?: keyof typeof tones;
}

/** A button that is only an icon, for frequent actions with a familiar sign. Rare or grave ones keep their text. */
export function IconButton({ icon, label, tip = label, tone = 'plain', ...props }: IconButtonProps) {
  return (
    <Button size="icon" variant="quiet" aria-label={label} data-tip={tip} className={cn('size-8 flex-none', tones[tone])} {...props}>
      <Icon name={icon} />
    </Button>
  );
}

/** Shows or hides the secret `name`. */
export function RevealButton({ name, shown, ...props }: { name: string; shown: boolean } & Pick<IconButtonProps, 'onClick'>) {
  const { t } = useI18n();
  return (
    <IconButton
      icon={shown ? 'hide' : 'show'}
      tone={shown ? 'on' : 'plain'}
      aria-pressed={shown}
      label={shown ? t('detail.hideLabel', { label: name }) : t('detail.showLabel', { label: name })}
      {...props}
    />
  );
}

/** Copies `name` and says so: with a check mark for two seconds, and with when the clipboard is cleared. */
export function CopyButton({ name, copy }: { name: string; copy: () => Promise<{ clearsAfterSeconds: number }> }) {
  const { t } = useI18n();
  const notify = useToast();
  const fail = useFailure();
  const [copied, setCopied] = useState(0);
  useEffect(() => {
    if (copied === 0) {
      return undefined;
    }
    const timer = setTimeout(() => {
      setCopied(0);
    }, 2000);
    return () => {
      clearTimeout(timer);
    };
  }, [copied]);
  return (
    <IconButton
      icon={copied > 0 ? 'check' : 'copy'}
      tone={copied > 0 ? 'ok' : 'plain'}
      label={t('detail.copyLabel', { label: name })}
      {...(copied > 0 && { tip: t('detail.copiedTip') })}
      onClick={() => {
        copy().then((result) => {
          setCopied((n) => n + 1);
          notify(t('detail.copied', { label: name, seconds: result.clearsAfterSeconds }));
        }, fail);
      }}
    />
  );
}
