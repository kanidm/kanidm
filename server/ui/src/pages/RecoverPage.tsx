import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type SubmitEvent } from "react";
import { useTranslation } from "react-i18next";
import { BackToSignIn } from "@/account/BackToSignIn";
import { PublicMessage } from "@/account/PublicMessage";
import { EMAIL } from "@/account/formats";
import { useAccountRequest } from "@/account/useAccountRequest";
import { isTurnedOff, requestRecovery } from "@/api/accountRequest";
import { Field } from "@/components/Field";
import { Button } from "@/components/ui/button";
import { Message } from "@/layout/Message";
import { ErrorNote } from "@/layout/Note";
import { PublicLayout } from "@/layout/PublicLayout";
import { siteQuery } from "@/session/queries";

/** Ask for a link to set new credentials. */
export function RecoverPage() {
  const { data: site } = useQuery(siteQuery);
  // If this is unknown, the server decides when the user continues.
  return <Recover isEnabled={site?.recovery_enabled ?? true} />;
}

function Recover({ isEnabled }: { isEnabled: boolean }) {
  const { t } = useTranslation();
  const input = useRef<HTMLInputElement>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const { mutate, error, isPending, isSuccess } = useAccountRequest(
    ({ email }: { email: string }, solution) => requestRecovery(email, solution),
  );
  useEffect(() => input.current?.focus(), []);

  if (!isEnabled || isTurnedOff(error)) {
    return (
      <PublicLayout>
        <PublicMessage
          key="off"
          title={t("recover.offTitle")}
          description={t("recover.off")}
          action={t("actions.backToSignIn")}
        />
      </PublicLayout>
    );
  }
  if (isSuccess) {
    return (
      <PublicLayout art="help">
        <PublicMessage
          key="sent"
          title={t("recover.sentTitle")}
          description={t("recover.sent")}
          action={t("actions.backToSignIn")}
        />
      </PublicLayout>
    );
  }
  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const email = input.current?.value.trim() ?? "";
    const isValid = EMAIL.test(email);
    setProblem(isValid ? null : email ? t("recover.fullEmail") : t("recover.enterEmail"));
    if (!isValid) {
      input.current?.focus();
    } else if (!isPending) {
      mutate({ email });
    }
  };
  return (
    // The picture is not for what went wrong.
    <PublicLayout art={error ? null : "help"}>
      <Message title={t("recover.title")} description={<p>{t("recover.description")}</p>}>
        {error && <ErrorNote error={error} />}
        <form noValidate onSubmit={submit} className="flex flex-col gap-4.5">
          <Field
            ref={input}
            label={t("recover.email")}
            error={problem}
            name="email"
            type="email"
            autoComplete="email"
            readOnly={isPending}
          />
          <Button type="submit" focusableWhenDisabled disabled={isPending}>
            {isPending ? t("recover.sending") : t("recover.submit")}
          </Button>
        </form>
        <BackToSignIn />
      </Message>
    </PublicLayout>
  );
}
