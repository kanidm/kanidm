import { useQueryClient } from "@tanstack/react-query";
import {
  createContext,
  use,
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useTranslation } from "react-i18next";
import type { AuthenticatedSession } from "@/api/session";
import { useInitialFocus } from "@/components/useInitialFocus";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  Dialog,
  DialogActions,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import { WaitForKey } from "@/components/WaitForKey";
import { refreshSession, sessionQuery } from "@/session/queries";
import { CredentialForm } from "./CredentialForm";
import { FailureNote } from "./FailureNote";
import { LoginFlow } from "./LoginFlow";
import { useLoginState, usePageRestore } from "./useLogin";

type Unlock = (onUnlocked?: () => void) => () => void;
const UnlockContext = createContext<Unlock | null>(null);

/**
 * Ask the user to unlock editing. The page keeps its state, and must let the user confirm a change
 * again afterwards instead of repeating it. `onUnlocked` can only show something, such as a form.
 * Returns a function that ends this, for when what the user wanted to do is not possible any more.
 */
export function useUnlockEditing(): Unlock {
  const unlock = use(UnlockContext);
  if (!unlock) {
    throw new Error("There is no session");
  }
  return unlock;
}

/**
 * Once `isOver`, this ends what something inside has asked the user to unlock editing for. That is for
 * a page on which the user can't do any of it any more. It has to stay there itself.
 */
export function UnlockScope({ isOver, children }: { isOver: boolean; children: ReactNode }) {
  const unlock = useUnlockEditing();
  const end = useRef<() => void>(undefined);
  const unlockHere = useCallback<Unlock>(
    (onUnlocked) => {
      end.current = unlock(onUnlocked);
      return end.current;
    },
    [unlock],
  );
  useEffect(() => {
    if (isOver) {
      end.current?.();
    }
  }, [isOver]);
  return <UnlockContext value={unlockHere}>{children}</UnlockContext>;
}

interface Attempt {
  flow: LoginFlow;
  /** What had the focus, to return it there. */
  opener: Element | null;
}

/** Provides `useUnlockEditing`, and its dialog. */
export function UnlockEditing({
  session,
  children,
}: {
  session: AuthenticatedSession;
  children: ReactNode;
}) {
  const client = useQueryClient();
  const { uuid, privilege } = session;
  const [attempt, setAttempt] = useState<Attempt | null>(null);
  const [isOpen, setIsOpen] = useState(false);
  const onUnlocked = useRef<() => void>(undefined);
  const lastFlow = useRef<LoginFlow>(null);
  // Only a session in this state can be unlocked. The server decides this too.
  const canUnlock = privilege.state === "reauth_required";
  if (isOpen && !canUnlock) {
    // The session shows that editing is unlocked, which can also happen in another tab.
    setIsOpen(false);
  }

  const open = useCallback(
    (next?: () => void) => {
      if (!canUnlock || isOpen) {
        return () => undefined;
      }
      const flow = new LoginFlow({
        purpose: "unlock",
        isSameAccount: async () => {
          const current = await refreshSession(client);
          return current.state === "authenticated" && current.uuid === uuid;
        },
        confirm: async () => {
          const current = await refreshSession(client);
          return (
            current.state === "authenticated" &&
            current.uuid === uuid &&
            current.privilege.state === "active"
          );
        },
      });
      setAttempt({ flow, opener: document.activeElement });
      onUnlocked.current = next;
      lastFlow.current = flow;
      setIsOpen(true);
      void flow.open();
      return () => {
        // The user can have opened it again for something else.
        if (lastFlow.current !== flow) {
          return;
        }
        lastFlow.current = null;
        onUnlocked.current = undefined;
        if (flow.getState().isSending) {
          // The server may already be unlocking editing.
          void client.invalidateQueries({ queryKey: sessionQuery.queryKey });
        }
        setIsOpen(false);
      };
    },
    [canUnlock, isOpen, client, uuid],
  );

  useEffect(() => {
    if (!isOpen) {
      if (privilege.state === "active") {
        onUnlocked.current?.();
      }
      onUnlocked.current = undefined;
    }
  }, [isOpen, privilege.state]);

  const changeOpen = (shouldOpen: boolean) => {
    const state = attempt?.flow.getState();
    if (!shouldOpen && state?.waitingFor === "key") {
      // Go back to the step before this one.
      attempt?.flow.cancelKey();
    } else if (shouldOpen || !state?.isSending) {
      // Once credentials were sent, the server may already be unlocking editing.
      setIsOpen(shouldOpen);
    }
  };

  usePageRestore(useCallback(() => setIsOpen(false), []));
  useEffect(() => (isOpen ? () => attempt?.flow.reset() : undefined), [isOpen, attempt]);

  return (
    <UnlockContext value={open}>
      {children}
      <Dialog open={isOpen} onOpenChange={changeOpen} disablePointerDismissal>
        {attempt && (
          <UnlockDialog flow={attempt.flow} opener={attempt.opener} username={session.spn} />
        )}
      </Dialog>
    </UnlockContext>
  );
}

interface DialogProps {
  flow: LoginFlow;
  opener: Element | null;
  username: string;
}

function UnlockDialog({ flow, opener, username }: DialogProps) {
  const { t } = useTranslation();
  const popup = useRef<HTMLDivElement>(null);
  return (
    <DialogContent
      ref={popup}
      // The first step can have the focus already.
      initialFocus={() => !popup.current?.contains(document.activeElement) && popup.current}
      finalFocus={() => {
        // What the user unlocked editing for can take the focus just after this.
        setTimeout(() => {
          if (document.activeElement === document.body) {
            // The button in the top bar is gone once editing is unlocked.
            const target =
              opener instanceof HTMLElement && opener.isConnected
                ? opener
                : document.querySelector<HTMLElement>("#content h1");
            target?.focus();
          }
        });
        return false;
      }}
    >
      <DialogTitle>{t("unlock.title")}</DialogTitle>
      <UnlockStep flow={flow} username={username} />
    </DialogContent>
  );
}

function UnlockStep({ flow, username }: Omit<DialogProps, "opener">) {
  const { t } = useTranslation();
  const state = useLoginState(flow);
  const { step, waitingFor, failure } = state;
  const isWaiting = waitingFor !== null;
  const note = <FailureNote state={state} purpose="unlock" />;
  const cancel = (
    <DialogClose disabled={state.isSending} className={buttonVariants({ variant: "outline" })}>
      {t("unlock.cancel")}
    </DialogClose>
  );

  switch (step.name) {
    case "opening":
      return (
        <>
          {!failure && <output className="text-muted-foreground">{t("app.loading")}</output>}
          {note}
          <DialogActions>
            {cancel}
            {failure && (
              <FirstButton onClick={() => void flow.open()}>{t("actions.retry")}</FirstButton>
            )}
          </DialogActions>
        </>
      );
    case "form": {
      const text = step.code ? t("unlock.code") : t("unlock.password");
      return (
        <>
          <DialogDescription id="unlock-description">
            {step.isAfterKey ? t("login.securityKeyAccepted") : text}
          </DialogDescription>
          {note}
          <CredentialForm
            key={step.code}
            state={state}
            purpose="unlock"
            code={step.code}
            {...(step.isAfterKey && { describedBy: "unlock-description" })}
            username={username}
            onSubmit={(values) => void flow.submitForm(values)}
          >
            <DialogActions>
              {cancel}
              <Button type="submit" focusableWhenDisabled disabled={isWaiting}>
                {t("unlock.submit")}
              </Button>
            </DialogActions>
          </CredentialForm>
        </>
      );
    }
    case "key": {
      const isPasskey = step.key === "passkey";
      if (isWaiting) {
        return (
          <>
            <DialogDescription>{t("login.followBrowser")}</DialogDescription>
            <WaitForKey>
              {isPasskey ? t("unlock.waitForPasskey") : t("unlock.waitForSecurityKey")}
            </WaitForKey>
            <DialogActions>
              <DialogClose
                disabled={state.isSending}
                className={buttonVariants({ variant: "outline" })}
              >
                {t("actions.cancel")}
              </DialogClose>
            </DialogActions>
          </>
        );
      }
      return (
        <>
          <DialogDescription>
            {isPasskey ? t("unlock.passkey") : t("unlock.securityKey")}
          </DialogDescription>
          {note}
          <DialogActions>
            {cancel}
            <FirstButton onClick={() => void flow.submitKey()}>
              {isPasskey ? t("unlock.usePasskey") : t("unlock.useSecurityKey")}
            </FirstButton>
          </DialogActions>
        </>
      );
    }
    case "leaving":
    case "username":
    case "method":
    case "done":
      return null;
  }
}

/** A button that has the focus when it appears. */
function FirstButton({ onClick, children }: { onClick: () => void; children: string }) {
  return (
    <Button ref={useInitialFocus<HTMLButtonElement>()} onClick={onClick}>
      {children}
    </Button>
  );
}
