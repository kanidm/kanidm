import { Link } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";
import { buttonVariants } from "@/components/ui/button";

/** For the pages that the user can't continue from. */
export function HomeLink() {
  const { t } = useTranslation();
  return (
    <Link to="/" className={buttonVariants()}>
      {t("notFound.home")}
    </Link>
  );
}
