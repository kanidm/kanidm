import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { KeyIcon } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type ReactNode, type SubmitEvent } from "react";
import { useTranslation } from "react-i18next";
import type { Method } from "@/api/auth";
import { Card } from "@/components/Card";
import { Field } from "@/components/Field";
import { useInitialFocus } from "@/components/useInitialFocus";
import { Button, buttonVariants } from "@/components/ui/button";
import { StatusCard } from "@/layout/Loading";
import { Message } from "@/layout/Message";
import { Note } from "@/layout/Note";
import { PageTitle } from "@/layout/PageTitle";
import { siteQuery } from "@/session/queries";
import { CredentialForm } from "./CredentialForm";
import {
  FailureNote,
  NOTE_ID,
  blockedReason,
  blockedText,
  type BlockedReason,
} from "./FailureNote";
import {
  LoginFlow,
  type KeyName,
  type LoginOptions,
  type LoginState,
  type Step,
} from "./LoginFlow";
import { useLoginState, usePageRestore } from "./useLogin";

interface Props {
  title: string;
  /** What signing in is for. */
  description?: string;
  /** The username to begin with. */
  initialUsername?: string;
  /** Why the user has to sign in, until they begin to. */
  note?: string | null;
  /** The page to show after an external provider returns the browser. */
  returnTo: string;
  /** See `LoginOptions`. Only the first one is used. */
  confirm: LoginOptions["confirm"];
}

/** Signing in, beginning with the username. */
export function SignIn({
  title,
  description,
  initialUsername = "",
  note,
  returnTo,
  confirm,
}: Props) {
  const { t } = useTranslation();
  const [username, setUsername] = useState(initialUsername);
  const [flow] = useState(() => new LoginFlow({ purpose: "signIn", returnTo, confirm }));
  const reset = useCallback(() => flow.reset(), [flow]);
  useEffect(() => reset, [reset]);
  usePageRestore(reset);
  const state = useLoginState(flow);
  const { step } = state;
  const blocked = blockedReason(state.failure);

  if (step.name === "leaving") {
    return <StatusCard>{t("login.leaving")}</StatusCard>;
  }
  if (blocked) {
    return <Blocked flow={flow} state={state} reason={blocked} />;
  }
  return (
    <SignInCard
      title={title}
      description={description}
      username={step.name === "username" ? null : username}
      isBusy={state.waitingFor === "server"}
      onChangeUser={() => flow.changeUsername()}
    >
      {note && step.name === "username" && !state.failure && !state.waitingFor && (
        <Note>{note}</Note>
      )}
      <FailureNote state={state} purpose="signIn" />
      <SignInStep
        flow={flow}
        state={state}
        username={username}
        onUsername={(value) => {
          setUsername(value);
          void flow.submitUsername(value);
        }}
      />
    </SignInCard>
  );
}

interface CardProps {
  title: string;
  description: string | undefined;
  /** Whose credentials to ask for, once that is known. */
  username: string | null;
  isBusy: boolean;
  onChangeUser: () => void;
  children: ReactNode;
}

/** A step of a login, below what it is for and whom. */
export function SignInCard({
  title,
  description,
  username,
  isBusy,
  onChangeUser,
  children,
}: CardProps) {
  const { t } = useTranslation();
  return (
    <Card className="flex w-full flex-col gap-4.5 p-7">
      <div className="flex flex-col gap-1 text-center">
        <PageTitle>{title}</PageTitle>
        {description && <p className="wrap-anywhere text-muted-foreground">{description}</p>}
        {username !== null && (
          <p className="wrap-anywhere text-muted-foreground">
            {t("login.asUser", { user: username })}{" "}
            <Button
              variant="link"
              size="inline"
              focusableWhenDisabled
              disabled={isBusy}
              onClick={onChangeUser}
            >
              {t("login.changeUser")}
            </Button>
          </p>
        )}
      </div>
      {children}
    </Card>
  );
}

interface StepProps {
  flow: LoginFlow;
  state: LoginState;
}

/** Shown in place of the login if trying again does not help. */
function Blocked({ flow, state, reason }: StepProps & { reason: BlockedReason }) {
  const { t } = useTranslation();
  const { title, description } = blockedText(reason, state.hasOtherMethods, t);
  const canChangeMethod = reason === "policy" && state.hasOtherMethods;
  return (
    <Message title={title} description={<p>{description}</p>}>
      <Button onClick={() => (canChangeMethod ? flow.changeMethod() : flow.changeUsername())}>
        {canChangeMethod
          ? t("login.changeMethod")
          : reason === "expired"
            ? t("login.changeAccount")
            : t("login.restart")}
      </Button>
    </Message>
  );
}

function SignInStep({
  flow,
  state,
  username,
  onUsername,
}: StepProps & { username: string; onUsername: (username: string) => void }) {
  const { step } = state;
  switch (step.name) {
    case "username":
      return <UsernameForm state={state} username={username} onSubmit={onUsername} />;
    case "method":
      return <Methods flow={flow} state={state} methods={step.methods} />;
    case "form":
      return (
        <PasswordForm flow={flow} state={state} step={step} purpose="signIn" username={username} />
      );
    case "key":
      return <WaitForKey flow={flow} state={state} name={step.key} />;
    case "leaving":
    case "opening":
    case "done":
      return null;
  }
}

/** A password, with a code if the account needs one. */
export function PasswordForm({
  flow,
  state,
  step,
  purpose,
  username,
}: StepProps & {
  step: Extract<Step, { name: "form" }>;
  purpose: "signIn" | "verify";
  username: string;
}) {
  const { t } = useTranslation();
  return (
    <>
      {step.isAfterKey && (
        <p id="after-key" className="text-center text-muted-foreground">
          {t("login.securityKeyAccepted")}
        </p>
      )}
      <CredentialForm
        key={step.code}
        state={state}
        purpose={purpose}
        code={step.code}
        {...(step.isAfterKey && { describedBy: "after-key" })}
        username={username}
        onSubmit={(values) => void flow.submitForm(values)}
      >
        <Button type="submit" focusableWhenDisabled disabled={state.waitingFor !== null}>
          {state.waitingFor ? t("login.signingIn") : t("actions.signIn")}
        </Button>
        <OtherMethod flow={flow} state={state} />
      </CredentialForm>
    </>
  );
}

function UsernameForm({
  state,
  username,
  onSubmit,
}: {
  state: LoginState;
  username: string;
  onSubmit: (username: string) => void;
}) {
  const { t } = useTranslation();
  const input = useRef<HTMLInputElement>(null);
  const [isMissing, setIsMissing] = useState(false);
  // This can change while the page is open.
  const { data: site, refetch } = useQuery({ ...siteQuery, staleTime: 0 });
  const byEmail = site?.email_login_enabled ?? false;
  const { failure, waitingFor } = state;

  useEffect(() => selectAll(input.current), []);
  useEffect(() => {
    if (failure) {
      selectAll(input.current);
    }
    if (failure?.kind === "unknownUsername") {
      void refetch();
    }
  }, [failure, refetch]);

  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const value = input.current?.value.trim() ?? "";
    setIsMissing(!value);
    if (value) {
      onSubmit(value);
    } else {
      input.current?.focus();
    }
  };

  let error: string | null = null;
  if (isMissing) {
    error = byEmail ? t("login.enterUsernameOrEmail") : t("login.enterUsername");
  } else if (failure?.kind === "unknownUsername") {
    error = byEmail ? t("login.unknownUsernameOrEmail") : t("login.unknownUsername");
  }
  return (
    <form noValidate onSubmit={submit} className="flex flex-col gap-4.5">
      <Field
        ref={input}
        label={byEmail ? t("login.usernameOrEmail") : t("login.username")}
        error={error}
        aria-describedby={failure ? NOTE_ID : undefined}
        name="username"
        autoComplete="username"
        autoCapitalize="none"
        spellCheck={false}
        defaultValue={username}
        readOnly={waitingFor !== null}
      />
      <Button type="submit" focusableWhenDisabled disabled={waitingFor !== null}>
        {t("login.continue")}
      </Button>
      <AccountLinks />
    </form>
  );
}

/** What somebody without credentials can do, if the administrator allows it. */
function AccountLinks() {
  const { t } = useTranslation();
  const { data: site } = useQuery(siteQuery);
  const style = buttonVariants({ variant: "link", size: "inline" });
  return (
    (site?.recovery_enabled || site?.signup_enabled) && (
      <div className="flex flex-wrap justify-between gap-2">
        {site.recovery_enabled && (
          <Link to="/recover" className={style}>
            {t("login.cannotSignIn")}
          </Link>
        )}
        {site.signup_enabled && (
          <Link to="/signup" className={style}>
            {t("login.requestAccount")}
          </Link>
        )}
      </div>
    )
  );
}

function selectAll(input: HTMLInputElement | null): void {
  input?.focus();
  input?.select();
}

function Methods({ flow, state, methods }: StepProps & { methods: Method[] }) {
  const { t } = useTranslation();
  const first = useInitialFocus<HTMLButtonElement>();
  const names: Record<Method, string> = {
    passkey: t("login.usePasskey"),
    passwordsecuritykey: t("login.usePasswordAndSecurityKey"),
    passwordmfa: t("login.usePasswordAndCode"),
    passwordbackupcode: t("login.usePasswordAndBackupCode"),
    password: t("login.usePassword"),
    oauth2trust: t("login.useProvider"),
  };
  return (
    <div className="flex flex-col gap-2.5">
      {methods.map((method, index) => (
        <Button
          key={method}
          ref={index === 0 ? first : null}
          variant={index === 0 ? "default" : "outline"}
          focusableWhenDisabled
          disabled={state.waitingFor !== null}
          onClick={() => void flow.chooseMethod(method)}
        >
          {(method === "passkey" || method === "passwordsecuritykey") && (
            <KeyIcon className="size-4.5" strokeWidth={1.8} aria-hidden />
          )}
          {names[method]}
        </Button>
      ))}
    </div>
  );
}

export function WaitForKey({ flow, state, name }: StepProps & { name: KeyName }) {
  const { t } = useTranslation();
  return (
    <>
      <output
        ref={useInitialFocus<HTMLOutputElement>()}
        tabIndex={-1}
        className="flex flex-col items-center gap-2.5 py-2 text-center outline-none"
      >
        <span className="grid size-14 place-items-center rounded-full bg-secondary">
          <KeyIcon className="size-6" strokeWidth={1.8} aria-hidden />
        </span>
        <span className="font-semibold">
          {name === "passkey" ? t("login.waitForPasskey") : t("login.waitForSecurityKey")}
        </span>
        <span className="text-muted-foreground">{t("login.followBrowser")}</span>
      </output>
      <Button
        variant="outline"
        focusableWhenDisabled
        disabled={state.waitingFor !== "key"}
        onClick={() => flow.cancelKey()}
      >
        {t("actions.cancel")}
      </Button>
    </>
  );
}

function OtherMethod({ flow, state }: StepProps) {
  const { t } = useTranslation();
  return (
    state.hasOtherMethods && (
      <Button
        variant="link"
        size="inline"
        className="self-center"
        focusableWhenDisabled
        disabled={state.waitingFor === "server"}
        onClick={() => flow.changeMethod()}
      >
        {t("login.changeMethod")}
      </Button>
    )
  );
}
