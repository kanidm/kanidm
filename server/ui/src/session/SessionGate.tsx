import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Navigate } from "@tanstack/react-router";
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
import { ServerUnreachableError } from "@/api/request";
import type { AuthenticatedSession, Session } from "@/api/session";
import { ToastProvider } from "@/components/Toast";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { AppLayout } from "@/layout/AppLayout";
import { PublicLayout } from "@/layout/PublicLayout";
import { UnlockEditing } from "@/login/UnlockEditing";
import { loginSearch } from "@/login/returnTo";
import { SignedOutPage } from "@/pages/SignedOutPage";
import { SessionCheck } from "./SessionCheck";
import { LeaveGuardContext, type LeaveGuard } from "./leaveGuard";
import { sessionQuery, signOutMutation } from "./queries";

const SessionContext = createContext<AuthenticatedSession | null>(null);

/** The current session, for components inside of `SessionGate`. */
export function useSession(): AuthenticatedSession {
  const session = use(SessionContext);
  if (!session) {
    throw new Error("There is no session");
  }
  return session;
}

const SignOutContext = createContext<(() => Promise<void>) | null>(null);

/**
 * Sign out of the current session. `SessionGate` shows a failure even if the server removed the
 * cookies, which takes away the page that called this.
 */
export function useSignOut(): () => Promise<void> {
  const signOut = use(SignOutContext);
  if (!signOut) {
    throw new Error("There is no session");
  }
  return signOut;
}

const CredentialsSavedContext = createContext<(isSaved: boolean) => void>(() => undefined);

/**
 * Tell `SessionGate` that the user saved credentials. The server ends the sessions that began with
 * a credential that was replaced, and the user should then see why.
 */
export function useSetCredentialsSaved(): (isSaved: boolean) => void {
  return use(CredentialsSavedContext);
}

/**
 * Show the pages inside only while there is a session. Without one, go to the login page. When a
 * session ends, show the reason in place of the page and keep the address, so that the page returns
 * with the session.
 */
export function SessionGate({ children }: { children: ReactNode }) {
  return (
    <SessionCheck>
      {(session) => <SessionPages session={session}>{children}</SessionPages>}
    </SessionCheck>
  );
}

function SessionPages({ session, children }: { session: Session; children: ReactNode }) {
  const client = useQueryClient();
  const { dataUpdatedAt, error } = useQuery(sessionQuery);
  const signOut = useMutation(signOutMutation(client));
  const leaveGuard = useRef<LeaveGuard>(null);
  const setLeaveGuard = useCallback((guard: LeaveGuard | null) => {
    leaveGuard.current = guard;
  }, []);

  const account = session.state === "authenticated" ? session.uuid : null;
  const [hadSession, setHadSession] = useState(false);
  const [hasSavedCredentials, setHasSavedCredentials] = useState(false);
  const [lastAccount, setLastAccount] = useState(account);
  if (account && !hadSession) {
    setHadSession(true);
  }
  if (account !== lastAccount) {
    setLastAccount(account);
    if (account) {
      // This does not concern a new session.
      setHasSavedCredentials(false);
    }
  }

  // An earlier failure to sign out does not concern a new account.
  const { reset } = signOut;
  useEffect(() => {
    if (account) {
      reset();
    }
  }, [account, reset]);

  if (session.state === "anonymous" && !hadSession) {
    return <Navigate to="/login" search={loginSearch()} replace />;
  }

  if (session.state !== "authenticated") {
    // A session can also end without the user, or in another tab.
    const hasLeft =
      signOut.isSuccess && session.state === "anonymous" && !hasSavedCredentials && !error;
    return (
      <PublicLayout art={hasLeft ? "signed_out" : null}>
        {error && <CheckError error={error} />}
        {/* If there was no answer, the session has been checked since. */}
        {signOut.error && !(signOut.error instanceof ServerUnreachableError) && (
          <SignOutError error={signOut.error} />
        )}
        <SignedOutPage
          key={session.state}
          reason={hasSavedCredentials ? "credentialsSaved" : session.state}
        />
      </PublicLayout>
    );
  }

  const signOutError = signOut.error && <SignOutError error={signOut.error} />;
  return (
    // The key discards everything that components hold for the previous account.
    <SessionContext key={session.uuid} value={session}>
      <SignOutContext value={signOut.mutateAsync}>
        <CredentialsSavedContext value={setHasSavedCredentials}>
          <LeaveGuardContext value={setLeaveGuard}>
            <ToastProvider>
              <UnlockEditing session={session}>
                <AppLayout
                  session={session}
                  checkedAt={dataUpdatedAt}
                  isSigningOut={signOut.isPending}
                  signOutError={signOutError}
                  onSignOut={() => {
                    const leave = () => signOut.mutate();
                    if (leaveGuard.current) {
                      leaveGuard.current(leave);
                      return false;
                    }
                    leave();
                    return true;
                  }}
                >
                  {error && <CheckError error={error} />}
                  {signOutError}
                  {children}
                </AppLayout>
              </UnlockEditing>
            </ToastProvider>
          </LeaveGuardContext>
        </CredentialsSavedContext>
      </SignOutContext>
    </SessionContext>
  );
}

/** The session could not be checked, but the server has not said that it ended. */
function CheckError({ error }: { error: Error }) {
  const { t } = useTranslation();
  return (
    <Alert>
      <AlertTitle>
        {error instanceof ServerUnreachableError ? t("unreachable.title") : t("errors.title")}
      </AlertTitle>
      <AlertDescription>{t("errors.stale")}</AlertDescription>
    </Alert>
  );
}

function SignOutError({ error }: { error: Error }) {
  const { t } = useTranslation();
  return (
    <Alert>
      <AlertTitle>{t("signOut.failedTitle")}</AlertTitle>
      <AlertDescription>
        {error instanceof ServerUnreachableError
          ? t("signOut.unreachable")
          : t("signOut.notConfirmed")}
      </AlertDescription>
    </Alert>
  );
}
