import { useBlocker } from "@tanstack/react-router";
import { useEffect, useEffectEvent, useState } from "react";
import { useLeaveGuard } from "./leaveGuard";

/**
 * Ask the user before they leave the page or sign out, for as long as there are changes. This is null
 * while there is nothing to ask. If the changes go while it asks, the user stays.
 */
export function useLeaveConfirmation(
  hasChanges: boolean,
): { confirm: () => void; stay: () => void } | null {
  const blocker = useBlocker({
    shouldBlockFn: () => hasChanges,
    enableBeforeUnload: () => hasChanges,
    withResolver: true,
  });
  // Signing out does not change the address, but also ends the page.
  const [signOut, setSignOut] = useState<(() => void) | null>(null);
  useLeaveGuard(hasChanges ? (leave) => setSignOut(() => leave) : null);
  if (!hasChanges && signOut) {
    setSignOut(null);
  }
  const isBlocked = blocker.status === "blocked";
  const leave = isBlocked ? blocker.proceed : signOut;
  const settle = useEffectEvent(() => {
    if (isBlocked) {
      blocker.reset();
    }
  });
  // Without the page there is nothing to ask. The router must not wait for an answer.
  useEffect(() => () => settle(), []);
  useEffect(() => {
    if (!hasChanges) {
      settle();
    }
  }, [hasChanges]);
  return hasChanges && leave
    ? {
        confirm: () => {
          setSignOut(null);
          leave();
        },
        stay: () => {
          setSignOut(null);
          if (isBlocked) {
            blocker.reset();
          }
        },
      }
    : null;
}
