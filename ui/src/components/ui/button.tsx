// Derived from shadcn/ui "button" (MIT), adapted: variant maps instead of class-variance-authority, no Slot.
import type { ButtonHTMLAttributes, Ref } from 'react';
import { cn } from '../../lib/cn';

const variants = {
  primary: 'bg-accent text-accent-ink border-transparent hover:opacity-90',
  outline: 'bg-panel text-ink border-line hover:bg-side',
  ghost: 'bg-transparent text-ink border-transparent hover:bg-side',
  quiet: 'border-transparent', // the caller sets the colours (IconButton)
  danger: 'bg-bad-soft text-bad border-transparent hover:opacity-90',
} as const;

const sizes = {
  sm: 'px-2 py-0.5 text-xs gap-1 rounded-md',
  md: 'px-3 py-1.5 text-sm gap-1.5 rounded-lg',
  icon: 'p-1.5 rounded-lg',
} as const;

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: keyof typeof variants;
  size?: keyof typeof sizes;
  ref?: Ref<HTMLButtonElement>;
}

export function Button({ variant = 'outline', size = 'md', className, type = 'button', ...props }: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        'inline-flex items-center justify-center border font-medium whitespace-nowrap',
        'disabled:cursor-not-allowed disabled:opacity-50',
        variants[variant],
        sizes[size],
        className,
      )}
      {...props}
    />
  );
}
