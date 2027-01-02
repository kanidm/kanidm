import { useQueryClient } from "@tanstack/react-query";
import { getRouteApi, useRouter } from "@tanstack/react-router";
import { useEffect, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { useSite } from "@/branding/site";
import { PublicLayout } from "@/layout/PublicLayout";
import { SignIn } from "@/login/SignIn";
import { safeReturnTo } from "@/login/returnTo";
import { SessionCheck } from "@/session/SessionCheck";
import { refreshSession } from "@/session/queries";

const route = getRouteApi("/login");

const layout = (canSplit: boolean, content: ReactNode) => (
  <PublicLayout canSplit={canSplit}>{content}</PublicLayout>
);

export function LoginPage() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const returnTo = safeReturnTo(route.useSearch().return_to);
  const site = useSite().isolatedName;
  return (
    <SessionCheck>
      {(session) => {
        if (session.state === "authenticated") {
          return <ReturnTo address={returnTo} />;
        }
        return (
          <SignIn
            title={t("login.title", { site })}
            returnTo={returnTo}
            confirm={async () => (await refreshSession(client)).state === "authenticated"}
            layout={layout}
          />
        );
      }}
    </SessionCheck>
  );
}

/** Replace the login page, so that going back does not lead to it. */
function ReturnTo({ address }: { address: string }) {
  const { history } = useRouter();
  useEffect(() => history.replace(address), [history, address]);
  return null;
}
