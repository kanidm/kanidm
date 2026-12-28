import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError } from "@/api/request";
import { WriterError, type Details, type Status } from "@/api/scimOutbound";
import { useSay } from "@/components/Toast";
import { useChange } from "@/entry/useChange";
import { useWhenUnlocked } from "@/entry/useWhenUnlocked";
import { useSession } from "@/session/SessionGate";
import { refreshSession } from "@/session/queries";
import type { Trouble } from "./describe";
import { refreshProvisioning } from "./queries";
import { useErrorDescription } from "./texts";

export interface DestinationState {
  status: Status;
  /** Null if there are only numbers, and undefined until that is known. */
  details: Details | null | undefined;
  /** What to call the application. */
  app: string;
  /** What is wrong, if anything is. */
  trouble: Trouble | null;
  /** Whether the status is from after the last time that editing was unlocked or locked. */
  isCurrent: boolean;
  /**
   * Whether the server has said what the user can change. It says that they can't change anything
   * until editing is unlocked, so controls are shown until then.
   */
  isKnown: boolean;
}

export interface Actions<Action> {
  /** The one whose dialog is open. */
  action: Action | null;
  /**
   * Whether somebody has changed the destination since the user chose this. They could have done
   * that while the user unlocked editing, before the dialog opened.
   */
  hasChanged: boolean;
  /** The destination as it was then. */
  seen: Status | null;
  isOffered: (action: Action) => boolean;
  /** Open the dialog, once editing is unlocked. */
  open: (action: Action) => void;
  close: () => void;
}

/** The dialogs of a page, each of which needs its own permission. */
export function useActions<Action>(
  { status, isCurrent, isKnown }: DestinationState,
  isAllowed: (action: Action) => boolean,
): Actions<Action> {
  const { t } = useTranslation();
  const say = useSay();
  const [chosen, setChosen] = useState<{ action: Action; seen: Status } | null>(null);
  const open = useWhenUnlocked(isCurrent, (next: NonNullable<typeof chosen>) =>
    isAllowed(next.action) ? setChosen(next) : say(t("provisioning.denied")),
  );
  return {
    action: chosen && chosen.action,
    hasChanged: chosen !== null && chosen.seen.revision !== status.revision,
    seen: chosen && chosen.seen,
    isOffered: (next) => !isKnown || isAllowed(next),
    open: (action) => open({ action, seen: status }),
    close: () => setChosen(null),
  };
}

/** Something that runs without a dialog, once editing is unlocked. */
export function useOperation<Target>(
  { isCurrent, app }: Pick<DestinationState, "isCurrent" | "app">,
  isAllowed: boolean,
  run: (target: Target) => Promise<void>,
  done: (target: Target) => string,
  /** Closes a dialog, which would hide the message from screen readers. */
  onEnd?: () => void,
): { start: (target: Target) => void; isPending: boolean } {
  const { t } = useTranslation();
  const announce = useSay();
  const say = (text: string) => {
    onEnd?.();
    announce(text);
  };
  const describe = useErrorDescription(app);
  const { submit, isPending } = useChange({
    change: run,
    onSuccess: (_result, target: Target) => say(done(target)),
    onError: (error) => say(describe(error)),
  });
  const start = useWhenUnlocked(isCurrent, (target: Target) =>
    isAllowed ? submit(target) : say(t("provisioning.denied")),
  );
  return { start, isPending };
}

export interface Check<Result> {
  /** Undefined until the answer is there. */
  result: Result | undefined;
  error: Error | null;
  /**
   * The result is still right, as far as is known. This is also true while editing is locked, when
   * the main button asks the user to unlock it.
   */
  isReady: boolean;
  /** The result is not the one that the user saw when they opened the dialog. */
  hasChanged: boolean;
  /** Make the change. If that fails, the user has to see again what it would do. */
  submit: (make: () => Promise<unknown>) => Promise<void>;
}

/** What a change would do, which the user has to see before they make it. */
export function useCheck<Result>(
  { destination, revision: latest }: Status,
  /** Null until the user has chosen it. */
  what: string | null,
  check: (signal: AbortSignal) => Promise<Result>,
): Check<Result> {
  const client = useQueryClient();
  const isLocked = useSession().privilege.state !== "active";
  const [opened, setOpened] = useState(latest);
  const [finished, setFinished] = useState<string | null>(null);
  const revision = finished ?? latest;
  // What the user saw when a change failed.
  const [refused, setRefused] = useState<string | null>(null);
  if (what === null && (opened !== latest || refused !== null)) {
    // Nothing about what they choose next can have changed since they saw it.
    setOpened(latest);
    setRefused(null);
  }
  // Another change in this client is no reason to do this again.
  const queryKey = ["provisioningCheck", destination, revision, what];
  const { data, error, isFetching } = useQuery({
    queryKey,
    queryFn: async ({ signal }) => {
      try {
        return await check(signal);
      } catch (reason) {
        const isStale =
          reason instanceof ApiError
            ? reason.status === 409
            : reason instanceof WriterError && reason.reason === "changed";
        if (isStale) {
          // The status is old. With the new one, this begins again.
          void refreshProvisioning(client);
        } else if (reason instanceof ApiError && reason.status === 403) {
          // Editing can have locked since the last check, or somebody took away the permission.
          void refreshProvisioning(client);
          await refreshSession(client).catch(() => null);
        }
        throw reason;
      }
    },
    enabled: !isLocked && what !== null,
    // The list must not change by itself while the user reads it.
    staleTime: Infinity,
    gcTime: 0,
    retry: false,
  });
  return {
    result: data,
    // It is checked again once editing is unlocked.
    error: isLocked ? null : error,
    isReady: isLocked || (data !== undefined && !error && !isFetching),
    hasChanged:
      revision !== opened ||
      (refused !== null && data !== undefined && JSON.stringify(data) !== refused),
    submit: async (make) => {
      try {
        await make();
      } catch (reason) {
        // The people or accounts can have changed without a change to the destination.
        setRefused(JSON.stringify(data));
        void client.resetQueries({ queryKey, exact: true });
        throw reason;
      }
      setFinished(revision);
    },
  };
}

/** Whether something is not as it was when a dialog about it was opened. */
export function useHasChanged(now: string | null): boolean {
  const [opened] = useState(now);
  return now !== opened;
}
