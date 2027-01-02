import { useEffect, useEffectEvent, useRef, useState, type ReactNode } from "react";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";

interface Props {
  title: string;
  description?: ReactNode;
  /** Changes whenever the dialog shows something else, which then gets the focus. */
  step?: string | undefined;
  /** Whether it can be longer than the screen, so that the user has to begin at the top. */
  isLong?: boolean | undefined;
  onClose: () => void;
  /**
   * Returns where the focus goes in the end, or null for what opened the dialog. What the page only
   * shows once the dialog is closed is there by then.
   */
  returnFocus?: (() => HTMLElement | null) | undefined;
  children: ReactNode;
}

function mainElement(popup: HTMLElement | null): HTMLElement | null {
  return (
    popup?.querySelector<HTMLElement>("input:not([hidden]), select, [data-main-action]") ?? popup
  );
}

const pageHeading = () => document.querySelector<HTMLElement>("h1");

/**
 * A dialog that is open for as long as it is shown. The focus begins in the first field or on the
 * main button, which cancels something destructive. In a long dialog, it begins on the title. It returns to what opened the dialog.
 */
export function PageDialog({
  title,
  description,
  step,
  isLong = false,
  onClose,
  returnFocus,
  children,
}: Props) {
  const [opener] = useState(() => document.activeElement);
  const popup = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (step) {
      mainElement(popup.current)?.focus();
    }
  }, [step]);
  const focusNext = useEffectEvent(() => returnFocus?.()?.focus());
  useEffect(
    () => () => {
      // `finalFocus` is too early for that, and moves the focus before this.
      queueMicrotask(() => {
        if (!popup.current) {
          focusNext();
        }
      });
      // What opened the dialog can go away together with it, which is too late for `finalFocus`.
      if (opener?.isConnected === false && document.activeElement === document.body) {
        pageHeading()?.focus();
      }
    },
    [opener],
  );
  return (
    <Dialog open onOpenChange={(isOpen) => !isOpen && onClose()} disablePointerDismissal>
      <DialogContent
        ref={popup}
        initialFocus={() => mainElement(popup.current)}
        finalFocus={() =>
          opener instanceof HTMLElement && opener.isConnected ? opener : pageHeading()
        }
      >
        <DialogTitle
          // Otherwise the browser would scroll to the button that gets the focus.
          {...(isLong && {
            tabIndex: -1,
            "data-main-action": true,
            className: "scroll-mt-10 outline-none",
          })}
        >
          {title}
        </DialogTitle>
        {description && <DialogDescription>{description}</DialogDescription>}
        {children}
      </DialogContent>
    </Dialog>
  );
}
