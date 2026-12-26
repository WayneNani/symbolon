import { useState, type ReactNode } from 'react';
import { useI18n } from '../i18n';
import { Button } from './ui/button';
import { Dialog, DialogClose, DialogContent } from './ui/dialog';

/** A question before a destructive action and what to run when the user confirms. */
export interface ConfirmRequest {
  title: string;
  body: string;
  /** What exactly is confirmed, below the consequences. */
  details?: ReactNode;
  /** Label of the confirming button. */
  confirm: string;
  onConfirm: () => void;
  /** Runs when the user cancels. */
  onCancel?: () => void;
}

export interface ConfirmDialogProps {
  /** null closes the dialog. */
  request: ConfirmRequest | null;
  onCancel: () => void;
}

/**
 * Asks before a destructive action (removing an attachment, purging an item). The question is the dialog title, the
 * consequences its description. "Abbrechen" comes first and gets the initial focus (Radix focuses the first button),
 * so Enter never confirms by accident.
 */
export function ConfirmDialog({ request, onCancel }: ConfirmDialogProps) {
  const { t } = useI18n();
  return (
    <Dialog open={request !== null} onOpenChange={onCancel}>
      {request !== null && (
        <DialogContent title={request.title} description={request.body} className="w-[min(440px,calc(100vw-32px))]">
          {request.details !== undefined && (
            <div className="flex max-h-[50vh] flex-col gap-1 overflow-y-auto px-[18px] pt-3">{request.details}</div>
          )}
          <div className="flex justify-end gap-2 px-[18px] py-3">
            <DialogClose asChild>
              <Button>{t('confirm.cancel')}</Button>
            </DialogClose>
            <Button variant="danger" onClick={request.onConfirm}>
              {request.confirm}
            </Button>
          </div>
        </DialogContent>
      )}
    </Dialog>
  );
}

/** The question of a view: `ask` opens it, `dialog` belongs into the view. Either answer closes it first. */
export function useConfirm(): { ask: (request: ConfirmRequest) => void; dialog: ReactNode } {
  const [request, setRequest] = useState<ConfirmRequest | null>(null);
  const close = () => {
    setRequest(null);
  };
  const ask = (next: ConfirmRequest) => {
    setRequest({
      ...next,
      onConfirm: () => {
        close();
        next.onConfirm();
      },
    });
  };
  const cancel = () => {
    close();
    request?.onCancel?.();
  };
  return { ask, dialog: <ConfirmDialog request={request} onCancel={cancel} /> };
}
