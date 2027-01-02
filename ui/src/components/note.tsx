import type { ReactNode } from 'react';
import { cn } from '../lib/cn';
import { Icon, type IconName } from './icons';

const tones = { info: 'bg-side text-ink', warn: 'bg-warn-soft text-warn', bad: 'bg-bad-soft text-bad', ok: 'bg-ok-soft text-ok' } as const;

/** A box with something the user must know before or after an action. */
export function Note({ tone, icon, title, children }: { tone: keyof typeof tones; icon: IconName; title?: string; children?: ReactNode }) {
  return (
    <div className={cn('flex gap-2.5 rounded-xl px-3 py-2 text-[13px]', tones[tone])}>
      <Icon name={icon} className="mt-0.5" />
      <div className="min-w-0 [overflow-wrap:anywhere]">
        {title !== undefined && <b className="block">{title}</b>}
        {children}
      </div>
    </div>
  );
}
