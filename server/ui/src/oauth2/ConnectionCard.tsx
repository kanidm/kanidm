import { queryOptions, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { getSecret, replaceSecret } from "@/api/oauth2Clients";
import { ActionDialog } from "@/administration/ActionDialog";
import { CopyDetail, type EntryState } from "@/administration/EntryPage";
import { useDialog } from "@/administration/useDialog";
import { Card } from "@/components/Card";
import { CopyText } from "@/components/CopyButton";
import { Button } from "@/components/ui/button";
import { Detail } from "@/entry/DetailsCard";
import { isPublicClient, titleOf } from "@/entry/describe";
import { ErrorNote, Note } from "@/layout/Note";

/** What the settings of the application need. */
export function ConnectionCard({ state }: { state: EntryState }) {
  const { t } = useTranslation();
  const { entry } = state;
  const [hasAll, setHasAll] = useState(false);
  const [isShowing, setIsShowing] = useState(false);
  const { dialog, isOffered, open, close } = useDialog<"replace">(
    state,
    entry.canRemove("oauth2_rs_basic_secret"),
    t("clients.denied"),
  );
  const id = entry.texts.name;
  const { origin } = window.location;
  const issuer = `${origin}/oauth2/openid/${id}`;
  const secret = { uuid: entry.uuid, name: titleOf(entry) };
  return (
    <Card className="flex flex-col gap-2">
      <h2 className="text-lg font-semibold">{t("clients.connect")}</h2>
      <p className="text-muted-foreground">{t("clients.connectText")}</p>
      <dl>
        {id && (
          <>
            <CopyRow name={t("clients.id")} value={id} />
            <CopyRow
              name={t("clients.discovery")}
              value={`${issuer}/.well-known/openid-configuration`}
            />
          </>
        )}
        {id && hasAll && (
          <>
            <CopyRow name={t("clients.issuer")} value={issuer} />
            <CopyRow name={t("clients.authorisation")} value={`${origin}/oauth2/authorise`} />
            <CopyRow name={t("clients.token")} value={`${origin}/oauth2/token`} />
            <CopyRow name={t("clients.userInformation")} value={`${issuer}/userinfo`} />
            <CopyRow name={t("clients.publicKeys")} value={`${issuer}/public_key.jwk`} />
          </>
        )}
        {isPublicClient(entry) ? (
          <Detail name={t("clients.secret")}>{t("clients.noSecret")}</Detail>
        ) : (
          entry.canSee("oauth2_rs_basic_secret") && (
            <Detail name={t("clients.secret")}>
              <span className="flex flex-wrap gap-2">
                <Button variant="outline" onClick={() => setIsShowing(true)}>
                  {t("clients.showSecret")}
                </Button>
                {isOffered && (
                  <Button variant="outline" onClick={() => open("replace")}>
                    {t("clients.replaceSecret")}
                  </Button>
                )}
              </span>
            </Detail>
          )
        )}
      </dl>
      {id && (
        <Button
          variant="link"
          size="inline"
          className="self-start px-0"
          aria-expanded={hasAll}
          onClick={() => setHasAll(!hasAll)}
        >
          {hasAll ? t("clients.showLess") : t("clients.showAll")}
        </Button>
      )}
      {isShowing && <SecretDialog {...secret} onClose={() => setIsShowing(false)} />}
      {dialog && <SecretDialog {...secret} isReplacing onClose={close} />}
    </Card>
  );
}

function CopyRow({ name, value }: { name: string; value: string }) {
  const { t } = useTranslation();
  return <CopyDetail name={name} label={t("clients.copyNamed", { name })} value={value} />;
}

/** Shows the secret, after replacing it if the user wants that. */
function SecretDialog({
  uuid,
  name,
  isReplacing = false,
  onClose,
}: {
  uuid: string;
  name: string;
  isReplacing?: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [isShown, setIsShown] = useState(!isReplacing);
  return (
    <ActionDialog
      title={t("clients.replaceSecretTitle")}
      description={t("clients.replaceSecretText", { name })}
      action={t("clients.replace")}
      isDestructive
      change={() => replaceSecret(uuid)}
      refused={t("clients.refused")}
      unconfirmed={t("clients.secretUnconfirmed")}
      onDone={() => setIsShown(true)}
      onClose={onClose}
      result={
        isShown
          ? {
              title: t("clients.secretTitle", { name }),
              description: isReplacing ? t("clients.newSecretText") : t("clients.secretText"),
              content: <Secret uuid={uuid} />,
            }
          : null
      }
    />
  );
}

/** It is only kept while it is shown. */
const secretQuery = (uuid: string) =>
  queryOptions({
    queryKey: ["client-secret", uuid],
    queryFn: ({ signal }) => getSecret(uuid, signal),
    gcTime: 0,
  });

function Secret({ uuid }: { uuid: string }) {
  const { t } = useTranslation();
  const { data: secret, error, refetch } = useQuery(secretQuery(uuid));
  if (secret) {
    return <CopyText label={t("clients.copySecret")}>{secret}</CopyText>;
  }
  if (secret === null) {
    return <Note>{t("clients.secretDenied")}</Note>;
  }
  return error ? (
    <>
      <ErrorNote error={error} />
      <Button variant="outline" className="self-start" onClick={() => void refetch()}>
        {t("actions.retry")}
      </Button>
    </>
  ) : (
    <output className="text-muted-foreground">{t("app.loading")}</output>
  );
}
