import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { replaceKeys, revokeKey, type Key } from "@/api/oauth2Clients";
import { ActionDialog } from "@/administration/ActionDialog";
import type { EntryState } from "@/administration/EntryPage";
import { Row, RowsCard, code } from "@/administration/RowsCard";
import { TimeField, useTimeCheck } from "@/administration/TimeField";
import { useDialog } from "@/administration/useDialog";
import { SelectField } from "@/components/Field";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/entry/dates";
import { hasAdfs, isPublicClient, titleOf } from "@/entry/describe";
import { entryQuery } from "@/entry/queries";
import { useSession } from "@/session/SessionGate";
import { ADFS_ALGORITHM, DEFAULT_ALGORITHM, stateOf } from "./keys";

/** What the server signs and encrypts with for an application. */
export function KeysCard({ state }: { state: EntryState }) {
  const { t } = useTranslation();
  const { entry } = state;
  const { uuid, client, canSee, canSet } = entry;
  const { dataUpdatedAt } = useQuery(entryQuery("oauth2_client", uuid, useSession()));
  const denied = t("clients.denied");
  const replacing = useDialog<"replace">(state, canSet("key_action_rotate"), denied);
  const revoking = useDialog<Key>(state, canSet("key_action_revoke"), denied);
  return (
    <>
      <RowsCard
        title={t("clients.keys")}
        description={t("clients.keysText")}
        button={
          replacing.isOffered && (
            <Button variant="outline" onClick={() => replacing.open("replace")}>
              {t("clients.replaceKeys")}
            </Button>
          )
        }
        none={
          client.keys.length === 0 &&
          (canSee("key_internal_data") ? t("profile.none") : t("entries.hidden"))
        }
      >
        <KeyRows
          keys={client.keys}
          algorithms={[
            entry.texts.oauth2_id_token_algorithm ?? DEFAULT_ALGORITHM,
            ...(hasAdfs(entry) ? [ADFS_ALGORITHM] : []),
          ]}
          unknown={
            isPublicClient(entry) && !canSee("oauth2_rs_adfs_compat") ? [ADFS_ALGORITHM] : []
          }
          // The keys are as they were when the server last answered.
          now={dataUpdatedAt}
          onRevoke={revoking.isOffered ? revoking.open : null}
        />
      </RowsCard>
      {replacing.dialog && <ReplaceKeysDialog uuid={uuid} onClose={replacing.close} />}
      {revoking.dialog && (
        <ActionDialog
          title={t("clients.revokeTitle")}
          description={t("clients.revokeText", { name: titleOf(entry) })}
          action={t("actions.revoke")}
          isDestructive
          change={() => revokeKey(uuid, revoking.dialog?.keyId ?? "")}
          done={t("clients.revoked")}
          refused={t("clients.refused")}
          onClose={revoking.close}
        />
      )}
    </>
  );
}

function KeyRows({
  keys,
  algorithms,
  unknown,
  now,
  onRevoke,
}: {
  keys: Key[];
  /** What the server signs with. */
  algorithms: string[];
  /** What it can also sign with, if the user can't see the setting. */
  unknown: string[];
  now: number;
  /** Null if the user can't. */
  onRevoke: ((key: Key) => void) | null;
}) {
  const { t } = useTranslation();
  const badges = {
    used: { children: t("clients.keyUsed"), tone: "success" },
    later: { children: t("clients.keyLater") },
    replaced: { children: t("clients.keyReplaced") },
    revoked: { children: t("clients.keyRevoked"), tone: "destructive" },
  } as const;
  const purposeOf = (usage: string) => {
    const [kind, name = ""] = usage.toUpperCase().split("_");
    switch (kind) {
      case "JWS":
        return t("clients.keySigns", { algorithm: name });
      case "JWE":
        return t("clients.keyEncrypts");
      default:
        return usage;
    }
  };
  const start = ({ validFrom }: Key) => Date.parse(validFrom);
  return keys
    .toSorted((a, b) => start(b) - start(a) || a.usage.localeCompare(b.usage))
    .map((key) => {
      const purpose = purposeOf(key.usage);
      const keyState = stateOf(key, keys, algorithms, now, unknown);
      return (
        <Row
          key={key.keyId}
          title={<span className={code}>{key.keyId}</span>}
          // The first keys have no real start.
          text={
            start(key) > 0
              ? t("clients.keyFrom", { purpose, date: formatDateTime(key.validFrom) })
              : purpose
          }
          badge={keyState ? badges[keyState] : undefined}
        >
          {onRevoke && key.status !== "revoked" && (
            <Button
              variant="remove"
              aria-label={t("clients.revokeNamed", { key: key.keyId })}
              onClick={() => onRevoke(key)}
            >
              {t("actions.revoke")}
            </Button>
          )}
        </Row>
      );
    });
}

function ReplaceKeysDialog({ uuid, onClose }: { uuid: string; onClose: () => void }) {
  const { t } = useTranslation();
  const [isLater, setIsLater] = useState(false);
  const [time, setTime] = useState("");
  const checkTime = useTimeCheck();
  return (
    <ActionDialog
      title={t("clients.replaceKeysTitle")}
      description={t("clients.replaceKeysText")}
      action={t("clients.replace")}
      change={() => replaceKeys(uuid, isLater ? new Date(time) : null)}
      done={t("profile.saved")}
      refused={t("clients.refused")}
      check={() => ({ time: isLater ? checkTime(time) : null })}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <>
          <SelectField
            label={t("clients.when")}
            name="when"
            disabled={isPending}
            options={[
              { value: "now", label: t("clients.now") },
              { value: "later", label: t("entries.atTime") },
            ]}
            value={isLater ? "later" : "now"}
            onChange={(event) => setIsLater(event.target.value === "later")}
          />
          {isLater && (
            <TimeField
              error={problems["time"]}
              readOnly={isPending}
              value={time}
              onValueChange={setTime}
            />
          )}
        </>
      )}
    </ActionDialog>
  );
}
