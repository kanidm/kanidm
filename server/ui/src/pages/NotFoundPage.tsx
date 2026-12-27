import { useTranslation } from "react-i18next";
import { HomeLink } from "@/layout/HomeLink";
import { Message } from "@/layout/Message";

export function NotFoundPage() {
  const { t } = useTranslation();
  return (
    <Message title={t("notFound.title")} description={<p>{t("notFound.description")}</p>}>
      <HomeLink />
    </Message>
  );
}
