import { useState } from "react";
import { useSay } from "@/components/Toast";
import { useWhenUnlocked } from "@/entry/useWhenUnlocked";
import type { EntryState } from "./EntryPage";

export interface DialogState<Dialog> {
  /** Null while none is open. */
  dialog: Dialog | null;
  /** Whether to show the buttons that open one. */
  isOffered: boolean;
  /** Open one, once editing is unlocked. */
  open: (dialog: Dialog) => void;
  close: () => void;
}

/** The dialogs that make one kind of change to an entry. `Dialog` says which one is open. */
export function useDialog<Dialog>(
  { isCurrent, isKnown }: Pick<EntryState, "isCurrent" | "isKnown">,
  isAllowed: boolean,
  /** Says that the user can't make the change, if that only shows once editing is unlocked. */
  denied: string,
): DialogState<Dialog> {
  const say = useSay();
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const open = useWhenUnlocked(isCurrent, (next: Dialog) =>
    isAllowed ? setDialog(next) : say(denied),
  );
  return { dialog, isOffered: !isKnown || isAllowed, open, close: () => setDialog(null) };
}
