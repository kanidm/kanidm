import { useEffect, useRef } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ApiError } from "@/api/request";
import { useUnlockEditing } from "@/login/UnlockEditing";
import { useSession } from "@/session/SessionGate";
import { refreshSession } from "@/session/queries";
import { ENTRIES_KEY } from "./queries";

export interface Change<Variables> {
  /** Editing has locked, so `submit` asks the user to unlock it instead. They then submit again. */
  isLocked: boolean;
  isPending: boolean;
  error: Error | null;
  submit: (variables: Variables) => void;
  reset: () => void;
}

/**
 * Make a change to an entry, which usually needs editing to be unlocked. `onSuccess` and `onError`
 * are only called while the component is shown. A late answer must not affect another page.
 */
export function useChange<Variables, Result>({
  change,
  onSuccess,
  onError,
  whileLocked = false,
}: {
  change: (variables: Variables) => Promise<Result>;
  onSuccess: (result: Result, variables: Variables) => Promise<void> | void;
  onError?: (error: Error) => void;
  /** The server also allows this change while editing is locked. */
  whileLocked?: boolean;
}): Change<Variables> {
  const client = useQueryClient();
  const { privilege } = useSession();
  const unlock = useUnlockEditing();
  const isLocked = !whileLocked && privilege.state !== "active";
  const isShown = useRef(false);
  // `isPending` only says so once this was rendered again, which is too late for two quick clicks.
  const isRunning = useRef(false);
  useEffect(() => {
    isShown.current = true;
    return () => {
      isShown.current = false;
    };
  }, []);
  const { mutate, isPending, error, reset } = useMutation({
    mutationFn: async (variables: Variables) => {
      try {
        return await change(variables);
      } catch (reason) {
        if (reason instanceof ApiError && reason.status === 403) {
          // Editing can have locked since the last check.
          await refreshSession(client).catch(() => null);
        }
        throw reason;
      }
    },
    onSuccess: (result, variables) => (isShown.current ? onSuccess(result, variables) : undefined),
    onError: (reason) => {
      if (isShown.current) {
        onError?.(reason);
      }
    },
    // Other pages show the entry too. Without an answer, the change can have been made as well.
    onSettled: () => {
      isRunning.current = false;
      void client.invalidateQueries({ queryKey: ENTRIES_KEY });
    },
    gcTime: 0,
  });
  const submit = (variables: Variables) => {
    if (isPending || isRunning.current) {
      return;
    }
    if (isLocked) {
      unlock();
    } else {
      isRunning.current = true;
      mutate(variables);
    }
  };
  return {
    isLocked,
    isPending,
    error,
    submit,
    // That would also forget a change that is not finished, and what comes of it.
    reset: () => {
      if (!isRunning.current) {
        reset();
      }
    },
  };
}
