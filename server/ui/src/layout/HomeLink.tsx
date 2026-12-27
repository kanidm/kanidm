import { useTranslation } from "react-i18next";
import { buttonVariants } from "@/components/ui/button";

/**
 * For the pages that kanidmd serves before cutover. Until then it has another UI at this address, so
 * the browser has to load it. The router would also add a slash, which that UI does not accept.
 */
export function HomeLink() {
  const { t } = useTranslation();
  return (
    <a href="/ui" className={buttonVariants()}>
      {t("notFound.home")}
    </a>
  );
}
