import { useQuery, useQueryClient } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";
import type { SeenItem } from "@/api/authorise";
import type { AuthoriseFlow, AuthoriseState, LoginStep, Step } from "@/authorise/AuthoriseFlow";
import { AccountCheck, useAuthorise } from "@/authorise/useAuthorise";
import { Card } from "@/components/Card";
import { Button } from "@/components/ui/button";
import { HomeLink } from "@/layout/HomeLink";
import { Loading, StatusCard } from "@/layout/Loading";
import { Message } from "@/layout/Message";
import { ErrorNote, Note } from "@/layout/Note";
import { PageTitle } from "@/layout/PageTitle";
import { PublicLayout } from "@/layout/PublicLayout";
import { useSite } from "@/layout/SiteLogo";
import { WithOperationId } from "@/layout/errorText";
import { SignIn } from "@/login/SignIn";
import { VerifyIdentity } from "@/login/VerifyIdentity";
import { listOf } from "@/oauth2/values";
import { accountOf, refreshSession, siteQuery } from "@/session/queries";
import { ErrorPage } from "./ErrorPage";

const route = getRouteApi("/authorise");
const failedRoute = getRouteApi("/authorise/failed");

/** An application sent the user here to sign in. The server has stored its request. */
export function AuthorisePage() {
  const { tx } = route.useSearch();
  return tx ? (
    <Transaction key={tx} tx={tx} />
  ) : (
    <PublicLayout>
      <Ended />
    </PublicLayout>
  );
}

/** The server sends the browser here if it can't accept the request of an application. */
export function AuthoriseFailedPage() {
  const { t } = useTranslation();
  const { opid } = failedRoute.useSearch();
  return (
    <PublicLayout>
      <Message
        title={t("authorise.invalidTitle")}
        description={
          <WithOperationId operationId={opid ?? null} report={t("authorise.invalidReport")}>
            {t("authorise.invalid")}
          </WithOperationId>
        }
      >
        <HomeLink />
      </Message>
    </PublicLayout>
  );
}

function Transaction({ tx }: { tx: string }) {
  const { flow, state } = useAuthorise(tx);
  // Some headings have the name of the site.
  const { isPending } = useQuery(siteQuery);
  if (isPending || state.step.name === "loading") {
    return <Loading />;
  }
  return (
    <PublicLayout>
      {"account" in state.step && <AccountCheck flow={flow} state={state} />}
      {/* The key discards what the user entered in an earlier step, and moves the focus. */}
      <CurrentStep key={state.id} tx={tx} flow={flow} state={state} step={state.step} />
    </PublicLayout>
  );
}

interface StepProps<Name extends Step["name"]> {
  flow: AuthoriseFlow;
  state: AuthoriseState;
  step: Extract<Step, { name: Name }>;
}

function CurrentStep({ tx, flow, state, step }: StepProps<Step["name"]> & { tx: string }) {
  const { t } = useTranslation();
  const app = state.app ?? t("authorise.unnamedApp");
  switch (step.name) {
    case "loading":
      return null;
    case "login":
    case "verify":
      return <Login tx={tx} flow={flow} state={state} step={step} />;
    case "dynamic_consent":
    case "consent":
      return <Consent flow={flow} state={state} step={step} />;
    case "redirect": {
      const { address, isWeb } = step.location;
      if (isWeb) {
        return <StatusCard>{t("authorise.leaving", { app })}</StatusCard>;
      }
      return (
        <Message
          title={t("authorise.openTitle", { app })}
          description={<p>{t("authorise.open")}</p>}
        >
          <Button
            className="py-1.5 wrap-anywhere whitespace-normal"
            onClick={() => window.location.assign(address)}
          >
            {t("authorise.openAction", { app })}
          </Button>
        </Message>
      );
    }
    case "denied":
      return (
        <Message
          title={t("authorise.deniedTitle", { app })}
          description={
            <WithOperationId operationId={step.operationId} report={t("authorise.deniedReport")}>
              {t("authorise.denied", { user: step.account.spn })}
            </WithOperationId>
          }
        >
          <Button
            focusableWhenDisabled
            disabled={state.waitingFor !== null}
            onClick={() => flow.switchAccount()}
          >
            {t("login.changeAccount")}
          </Button>
        </Message>
      );
    case "ended":
      return <Ended />;
    case "failed":
      return <ErrorPage error={step.error} onRetry={() => void flow.refresh()} />;
  }
}

function Login({ tx, flow, state, step }: StepProps<LoginStep["name"]> & { tx: string }) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const site = useSite().name || t("app.name");
  const app = state.app ?? t("authorise.unnamedApp");
  const note = state.note?.kind === "again" ? t("authorise.again", { app }) : null;
  const confirm = (isAccepted: boolean) => flow.completeLogin(step, isAccepted);

  if (step.name === "login") {
    return (
      <SignIn
        title={t("login.title", { site })}
        description={t("authorise.login", { app })}
        initialUsername={step.hint}
        note={note}
        returnTo={`/ui/authorise?tx=${tx}`}
        confirm={confirm}
      />
    );
  }
  const { spn, uuid } = step.account;
  return (
    <VerifyIdentity
      title={t("authorise.verifyTitle")}
      description={t("authorise.verify", { app })}
      // The rest is the domain, which the user does not enter.
      username={spn.replace(/@[^@]*$/, "")}
      note={note}
      isSameAccount={async () => accountOf(await refreshSession(client)) === uuid}
      confirm={confirm}
      onChangeUser={() => flow.switchAccount()}
    />
  );
}

/** What the application can see, and the names of the scopes that this client doesn't know. */
function Access({
  title,
  seen,
  email = null,
  other,
  resources,
  later,
}: {
  title: string;
  seen: SeenItem[];
  email?: string | null;
  other: string[];
  resources: string[];
  later: string;
}) {
  const { t } = useTranslation();
  const names: Record<SeenItem, string> = {
    name: t("consent.name"),
    email: t("consent.email"),
    groups: t("consent.groups"),
    sshKeys: t("consent.sshKeys"),
  };
  return (
    <div className="flex flex-col gap-2 wrap-anywhere">
      <p>{title}</p>
      <ul className="flex flex-col gap-2 rounded-md bg-secondary px-4 py-3.5">
        {seen.map((item) => (
          <li key={item}>
            {names[item]}
            {item === "email" && email && <span className="text-muted-foreground"> {email}</span>}
          </li>
        ))}
      </ul>
      {other.length > 0 && (
        <p>
          {t("consent.other")} <span className="font-mono text-sm">{other.join(", ")}</span>
        </p>
      )}
      {resources.length > 0 && (
        <p>
          {t("consent.resource")}{" "}
          <bdi dir="ltr" className="font-mono text-sm">
            {listOf(resources)}
          </bdi>
        </p>
      )}
      <p className="text-muted-foreground">{later}</p>
    </div>
  );
}

/** No administrator knows this application, so nothing that it says about itself is confirmed. */
function UnverifiedApp({ step }: Pick<StepProps<"dynamic_consent">, "step">) {
  const { t } = useTranslation();
  return (
    <>
      <p>{t("dynamicConsent.warning")}</p>
      <dl className="flex flex-col gap-2.5 rounded-md bg-secondary px-4 py-3.5 wrap-anywhere">
        <div>
          <dt className="text-muted-foreground">{t("dynamicConsent.label")}</dt>
          {step.unverifiedLabel ? (
            <>
              <dd className="font-medium">
                <bdi>{step.unverifiedLabel}</bdi>
              </dd>
              <dd>{t("connectedApps.nameUnchecked")}</dd>
            </>
          ) : (
            <dd>{t("connectedApps.nameMissing")}</dd>
          )}
        </div>
        <div>
          <dt className="text-muted-foreground">{t("connectedApps.id")}</dt>
          <dd className="font-mono text-sm">{step.registration}</dd>
        </div>
      </dl>
    </>
  );
}

function Consent({ flow, state, step }: StepProps<"consent" | "dynamic_consent">) {
  const { t } = useTranslation();
  const app = state.app ?? t("authorise.unnamedApp");
  const { note, waitingFor } = state;
  const isWaiting = waitingFor !== null;
  const dynamic = step.name === "dynamic_consent";
  return (
    <Card className="flex w-full flex-col gap-4.5 p-7">
      <div className="flex flex-col gap-1.5 text-center">
        <PageTitle>
          {dynamic
            ? t("dynamicConsent.title", { service: step.serviceName })
            : t("consent.title", { app })}
        </PageTitle>
        <p className="wrap-anywhere text-muted-foreground">
          {t("consent.account", { user: step.account.spn })}{" "}
          <Button
            variant="link"
            size="inline"
            focusableWhenDisabled
            disabled={isWaiting}
            onClick={() => flow.switchAccount()}
          >
            {t("login.changeUser")}
          </Button>
        </p>
      </div>
      {note?.kind === "changed" && <Note>{t("consent.changed")}</Note>}
      {note?.kind === "error" && <ErrorNote error={note.error} />}
      {dynamic ? (
        <>
          <UnverifiedApp step={step} />
          <Access
            title={t("dynamicConsent.seen")}
            seen={step.seen}
            other={step.other}
            resources={step.resources}
            later={
              step.backgroundAccess
                ? t("dynamicConsent.background")
                : t("dynamicConsent.noBackground")
            }
          />
        </>
      ) : (
        <Access
          title={t("consent.seen", { app })}
          seen={step.seen}
          email={step.email}
          other={step.other}
          resources={step.resources}
          later={t("consent.later")}
        />
      )}
      <div className="flex flex-col gap-2.5">
        <Button
          focusableWhenDisabled
          disabled={isWaiting}
          onClick={() => void flow.decide("permit", step)}
        >
          {waitingFor === "permit"
            ? t("consent.continuing")
            : dynamic
              ? t("dynamicConsent.allow")
              : t("login.continue")}
        </Button>
        <Button
          variant="outline"
          focusableWhenDisabled
          disabled={isWaiting}
          onClick={() => void flow.decide("reject", step)}
        >
          {dynamic ? t("dynamicConsent.deny") : t("actions.cancel")}
        </Button>
      </div>
    </Card>
  );
}

/** The user has to begin again from the application. Nothing here says which one that was. */
function Ended() {
  const { t } = useTranslation();
  return (
    <Message title={t("authorise.endedTitle")} description={<p>{t("authorise.ended")}</p>}>
      <HomeLink />
    </Message>
  );
}
