import { useTranslation } from "react-i18next";
import type { Entry } from "@/api/entry";
import { ListPage } from "@/administration/ListPage";
import { useSite } from "@/branding/site";
import { useDisplayNameField, useNameField } from "@/entry/fields";
import { isPublicClient } from "@/entry/describe";
import { useHomePageField } from "@/oauth2/fields";

/** The OAuth2 clients that the user can see. */
export function OAuth2ClientsPage() {
  const { t } = useTranslation();
  const site = useSite().isolatedName;
  const fields = [
    useDisplayNameField(),
    useNameField({ label: t("entries.name"), hint: t("clients.newNameHint") }),
    useHomePageField(t("clients.newHomePageHint")),
  ];
  return (
    <ListPage
      type="oauth2_client"
      title={t("clients.title")}
      newLabel={t("clients.new")}
      search={{
        name: t("clients.id"),
        attribute: "displayname",
        both: t("clients.search"),
      }}
      texts={{
        none: t("clients.none"),
        failed: t("clients.failed"),
        denied: t("clients.listDenied"),
        tooMany: t("clients.tooMany"),
      }}
      subtitle={({ texts }) => (texts.displayname ? texts.name : undefined)}
      columns={[
        {
          attribute: "oauth2_rs_origin_landing",
          title: t("clients.homePage"),
          cell: ({ texts }) => texts.oauth2_rs_origin_landing,
        },
        {
          attribute: "class",
          title: t("clients.type"),
          cell: (client: Entry) =>
            isPublicClient(client) ? t("clients.public") : t("clients.confidential"),
        },
      ]}
      creation={{
        title: t("clients.newTitle"),
        description: t("clients.newText", { site }),
        fields,
        refused: t("clients.createRefused"),
        kinds: {
          label: t("clients.type"),
          hint: t("clients.typeHint"),
          options: [
            { value: "_basic", label: t("clients.confidentialText") },
            { value: "_public", label: t("clients.publicText") },
          ],
        },
        tab: "connection",
      }}
    />
  );
}
