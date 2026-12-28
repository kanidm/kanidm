import { useEffect, useRef, useState, type ReactNode } from "react";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";

interface Props {
  title: string;
  description?: ReactNode;
  /** Changes whenever the dialog shows something else, which then gets the focus. */
  step?: string | undefined;
  onClose: () => void;
  children: ReactNode;
}

function mainElement(popup: HTMLElement | null): HTMLElement | null {
  return (
    popup?.querySelector<HTMLElement>("input:not([hidden]), select, [data-main-action]") ?? popup
  );
}

/**
 * A dialog that is open for as long as it is shown. The focus begins in the first field or on the
 * main button, which cancels something destructive. It returns to what opened the dialog.
 */
export function PageDialog({ title, description, step, onClose, children }: Props) {
  const [opener] = useState(() => document.activeElement);
  const popup = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (step) {
      mainElement(popup.current)?.focus();
    }
  }, [step]);
  return (
    <Dialog open onOpenChange={(isOpen) => !isOpen && onClose()} disablePointerDismissal>
      <DialogContent
        ref={popup}
        initialFocus={() => mainElement(popup.current)}
        finalFocus={() =>
          opener instanceof HTMLElement && opener.isConnected
            ? opener
            : document.querySelector<HTMLElement>("h1")
        }
      >
        <DialogTitle>{title}</DialogTitle>
        {description && <DialogDescription>{description}</DialogDescription>}
        {children}
      </DialogContent>
    </Dialog>
  );
}
