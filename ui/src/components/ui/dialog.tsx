// Derived from shadcn/ui "dialog" (MIT), on @radix-ui/react-dialog (focus trap, Escape, outside click, aria-modal,
// hiding the rest of the page from assistive technology).
//
// Deliberately without Radix's <Dialog.Overlay>: the overlay wraps react-remove-scroll, which injects a <style>
// element at runtime and therefore violates the strict CSP (style-src 'self'). The backdrop below is a plain element;
// scroll locking is not needed because the app shell never scrolls the document body.
import * as RadixDialog from '@radix-ui/react-dialog';
import type { ReactNode } from 'react';
import { cn } from '../../lib/cn';

export const Dialog = RadixDialog.Root;
export const DialogClose = RadixDialog.Close;

interface DialogContentProps {
  title: string;
  description: string;
  /** Visually hide title and description (they still label the dialog for screen readers). */
  hideHeader?: boolean;
  className?: string;
  children: ReactNode;
}

export function DialogContent({ title, description, hideHeader = false, className, children }: DialogContentProps) {
  return (
    <RadixDialog.Portal>
      <div className="fixed inset-0 z-40 bg-backdrop" aria-hidden="true" />
      <RadixDialog.Content
        className={cn(
          'fixed top-[12vh] left-1/2 z-50 flex max-h-[76vh] w-[min(560px,calc(100vw-32px))] -translate-x-1/2 flex-col',
          'overflow-hidden rounded-2xl border border-line bg-panel text-ink shadow-2xl',
          className,
        )}
      >
        <div className={cn('border-b border-line px-[18px] py-4', hideHeader && 'sr-only')}>
          <RadixDialog.Title className="m-0 text-base font-semibold">{title}</RadixDialog.Title>
          <RadixDialog.Description className="m-0 text-[13px] text-muted">{description}</RadixDialog.Description>
        </div>
        {children}
      </RadixDialog.Content>
    </RadixDialog.Portal>
  );
}
