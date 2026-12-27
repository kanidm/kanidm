import { useTranslation } from "react-i18next";
import type { Summary } from "@/api/scimOutbound";
import { Badge } from "@/components/Badge";
import type { Trouble } from "./describe";

/** Whether changes are sent to a destination. */
export function StateBadge({
  destination: { enabled, paused },
  trouble,
}: {
  destination: Pick<Summary, "enabled" | "paused">;
  trouble: Trouble | null;
}) {
  const { t } = useTranslation();
  if (!enabled) {
    return <Badge>{t("provisioning.off")}</Badge>;
  }
  if (paused) {
    return <Badge>{t("provisioning.paused")}</Badge>;
  }
  return trouble ? (
    <Badge tone="destructive">{t("provisioning.attention")}</Badge>
  ) : (
    <Badge tone="success">{t("provisioning.on")}</Badge>
  );
}
