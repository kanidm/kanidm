import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type SubmitEvent } from "react";
import { useTranslation } from "react-i18next";
import { BackToSignIn } from "@/account/BackToSignIn";
import { PublicMessage } from "@/account/PublicMessage";
import { EMAIL, USERNAME } from "@/account/formats";
import { useAccountRequest } from "@/account/useAccountRequest";
import { isTurnedOff, requestSignup } from "@/api/accountRequest";
import { Field } from "@/components/Field";
import { focusFirstInvalid } from "@/components/focus";
import { Button } from "@/components/ui/button";
import { Message } from "@/layout/Message";
import { ErrorNote } from "@/layout/Note";
import { PublicLayout } from "@/layout/PublicLayout";
import { siteQuery } from "@/session/queries";

/** Ask for an account. */
export function SignupPage() {
  const { data: site } = useQuery(siteQuery);
  return (
    <PublicLayout>
      {/* If this is unknown, the server decides when the user continues. */}
      <Signup isEnabled={site?.signup_enabled ?? true} />
    </PublicLayout>
  );
}

export function SignupOff() {
  const { t } = useTranslation();
  return (
    <PublicMessage
      title={t("signup.offTitle")}
      description={t("signup.off")}
      action={t("actions.backToSignIn")}
    />
  );
}

interface Errors {
  username?: string | null;
  displayName?: string | null;
  email?: string | null;
}

function Signup({ isEnabled }: { isEnabled: boolean }) {
  const { t } = useTranslation();
  const form = useRef<HTMLFormElement>(null);
  const [errors, setErrors] = useState<Errors>({});
  const { mutate, error, isPending, isSuccess } = useAccountRequest(requestSignup);
  useEffect(() => form.current?.querySelector("input")?.focus(), []);
  useEffect(() => focusFirstInvalid(form.current, errors), [errors]);

  if (!isEnabled || isTurnedOff(error)) {
    return <SignupOff key="off" />;
  }
  if (isSuccess) {
    return (
      <PublicMessage
        key="sent"
        title={t("recover.sentTitle")}
        description={t("signup.sent")}
        action={t("actions.backToSignIn")}
      />
    );
  }
  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const read = (name: string) => {
      const value = data.get(name);
      return typeof value === "string" ? value.trim() : "";
    };
    const [username, displayName, email] = [read("username"), read("displayName"), read("email")];
    const next: Errors = {
      username: USERNAME.test(username) ? null : t("profile.enterUsername"),
      displayName: displayName ? null : t("profile.enterDisplayName"),
      email: EMAIL.test(email) ? null : email ? t("recover.fullEmail") : t("recover.enterEmail"),
    };
    setErrors(next);
    if (!isPending && !next.username && !next.displayName && !next.email) {
      mutate({ username, display_name: displayName, email });
    }
  };
  return (
    <Message title={t("signup.title")} description={<p>{t("signup.description")}</p>}>
      {error && <ErrorNote error={error} />}
      <form ref={form} noValidate onSubmit={submit} className="flex flex-col gap-4.5">
        <Field
          label={t("signup.username")}
          hint={t("signup.usernameHint")}
          error={errors.username}
          name="username"
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          readOnly={isPending}
        />
        <Field
          label={t("signup.displayName")}
          error={errors.displayName}
          name="displayName"
          autoComplete="name"
          readOnly={isPending}
        />
        <Field
          label={t("recover.email")}
          error={errors.email}
          name="email"
          type="email"
          autoComplete="email"
          readOnly={isPending}
        />
        <Button type="submit" focusableWhenDisabled disabled={isPending}>
          {isPending ? t("recover.sending") : t("signup.submit")}
        </Button>
      </form>
      <BackToSignIn />
    </Message>
  );
}
