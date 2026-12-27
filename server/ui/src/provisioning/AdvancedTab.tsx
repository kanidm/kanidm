import type { ComponentProps } from "react";
import { useTranslation } from "react-i18next";
import { isChosen } from "@/api/scimOutbound";
import { Row, RowsCard, code } from "@/administration/RowsCard";
import { Button } from "@/components/ui/button";
import type { DestinationActions } from "./rights";
import { formatSeconds } from "./texts";
import type { DestinationState } from "./useActions";

/** Which server sends the changes. */
export function AdvancedTab({
  state: { status },
  actions: { isOffered, open },
}: {
  state: DestinationState;
  actions: DestinationActions;
}) {
  const { t } = useTranslation();
  const { designation, health, local_activation: activation } = status;
  const isDrained = health?.drained ?? false;
  const isHere = designation !== null && activation !== "not_designated";
  const canStart = isChosen(status);
  // Only a server that is running can vouch for what it sent.
  const canStop = canStart && activation === "active";
  const seenAt = health?.seen_at ?? null;
  const elsewhere =
    seenAt === null
      ? t("provisioning.serverElsewhere")
      : t("provisioning.serverHeard", { date: formatSeconds(seenAt) });
  let text: string | undefined;
  let badge: ComponentProps<typeof Row>["badge"] = {
    tone: "success",
    children: t("provisioning.inUse"),
  };
  if (isDrained) {
    text = t("provisioning.serverDrained");
    badge = { children: t("provisioning.stopped") };
  } else if (!isHere) {
    text = elsewhere;
  } else if (activation !== "active") {
    text = activation === "unavailable" ? t("provisioning.serverUnknown") : undefined;
    badge = { children: t("provisioning.stopped") };
  }
  return (
    <RowsCard
      title={t("provisioning.server")}
      description={t("provisioning.serverText")}
      button={
        canStart
          ? canStop &&
            isOffered("move") && (
              <Button variant="outline" onClick={() => open("move")}>
                {t("provisioning.moveButton")}
              </Button>
            )
          : isOffered("use") &&
            (!isHere || isDrained) && (
              <Button variant="outline" onClick={() => open("use")}>
                {t("provisioning.use")}
              </Button>
            )
      }
      none={!designation && t("provisioning.serverNone")}
    >
      {designation && (
        <Row
          title={isHere ? t("provisioning.serverHere") : t("provisioning.serverOther")}
          text={
            <>
              <p className={code}>{designation.replica}</p>
              {text && <p>{text}</p>}
            </>
          }
          badge={badge}
        >
          {canStop && isOffered("stop") && (
            <Button
              variant="remove"
              aria-label={t("provisioning.stopServer")}
              onClick={() => open("stop")}
            >
              {t("provisioning.stop")}
            </Button>
          )}
          {canStart && !canStop && isOffered("start") && (
            <Button
              variant="ghost"
              aria-label={t("provisioning.startServer")}
              onClick={() => open("start")}
            >
              {t("provisioning.start")}
            </Button>
          )}
        </Row>
      )}
    </RowsCard>
  );
}
