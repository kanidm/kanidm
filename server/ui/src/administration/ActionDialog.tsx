import { useBlocker } from "@tanstack/react-router";
import { useEffect, useRef, useState, type ComponentProps, type ReactNode } from "react";
import { InvalidResponseError, ServerUnreachableError } from "@/api/request";
import { focusFirstInvalid } from "@/components/focus";
import { useSay } from "@/components/Toast";
import { ChangeError } from "@/entry/ChangeError";
import { useChange } from "@/entry/useChange";
import { Note } from "@/layout/Note";
import { ChangeDialog } from "./ChangeDialog";

/** The problem of each field that has one. */
export type Problems = Record<string, string | null | undefined>;

const hasProblem = (problems: Problems) => Object.values(problems).some(Boolean);

interface Props<Result> {
  title: string;
  description: string;
  /** What the main button does. */
  action: string;
  isDestructive?: boolean;
  /** Called with what the user has entered by then. */
  change: () => Promise<Result>;
  /** Shown for a moment after the change was made. */
  done?: string;
  /** Shown if the user can't make the change. */
  refused: string;
  /** Shown if the server can't accept the change, in place of a general text. */
  invalid?: string | undefined;
  /** Says why the change was not made, if a general text is not enough. */
  explain?: (error: Error) => string | null;
  isReady?: ComponentProps<typeof ChangeDialog>["isReady"];
  /**
   * Shown from when an answer is lost, if the user has to know that the change can have been made.
   * They then can't leave the page before there is an answer.
   */
  unconfirmed?: string;
  /** Called before the change, which is only made if there is no problem. */
  check?: () => Problems;
  /** The problems that the server had with a field. */
  problemsOf?: (error: Error) => Problems;
  /** Closes the dialog, unless it shows a result. */
  onDone?: (result: Result) => Promise<void> | void;
  onClose: () => void;
  result?: ComponentProps<typeof ChangeDialog>["result"];
  children?: (state: { problems: Problems; isPending: boolean }) => ReactNode;
}

/** A dialog that makes one change. */
export function ActionDialog<Result>({
  change: make,
  done,
  refused,
  invalid,
  explain,
  isReady = true,
  unconfirmed,
  check = () => ({}),
  problemsOf = () => ({}),
  onClose,
  onDone = onClose,
  children,
  ...dialog
}: Props<Result>) {
  const say = useSay();
  const fields = useRef<HTMLDivElement>(null);
  const [problems, setProblems] = useState<Problems>({});
  useEffect(() => focusFirstInvalid(fields.current, problems), [problems]);
  // This stays if the user tries again and the server refuses that.
  const [lost, setLost] = useState<string | null>(null);
  const change = useChange({
    change: make,
    onSuccess: async (result) => {
      if (done) {
        say(done);
      }
      await onDone(result);
    },
    onError: (error) => {
      setProblems(problemsOf(error));
      if (error instanceof ServerUnreachableError || error instanceof InvalidResponseError) {
        setLost(unconfirmed ?? null);
      }
    },
  });
  const submit = () => {
    if (isReady !== true) {
      return;
    }
    const found = check();
    change.reset();
    setProblems(found);
    if (!hasProblem(found)) {
      change.submit(undefined);
    }
  };
  const { error, isPending } = change;
  useBlocker({
    shouldBlockFn: () => isPending,
    enableBeforeUnload: () => isPending,
    disabled: !unconfirmed,
  });
  return (
    <ChangeDialog
      {...dialog}
      change={change}
      isReady={isReady}
      note={
        error &&
        !hasProblem(problemsOf(error)) &&
        !(unconfirmed && error instanceof ServerUnreachableError) && (
          <ChangeError
            error={error}
            refused={refused}
            invalid={invalid}
            text={explain?.(error) ?? null}
          />
        )
      }
      onSubmit={submit}
      onClose={onClose}
    >
      {/* This matters even if editing has locked meanwhile. */}
      {lost && <Note>{lost}</Note>}
      {children && (
        <div ref={fields} className="contents">
          {children({ problems, isPending })}
        </div>
      )}
    </ChangeDialog>
  );
}
