import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { EntryHeader, EntryPage, UuidDetail, type EntryState } from "@/administration/EntryPage";
import { GroupsCard } from "@/administration/GroupsCard";
import { ResetCard } from "@/administration/ResetCard";
import { ValidityBadge } from "@/administration/ValidityBadge";
import { Badge } from "@/components/Badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { DetailsCard } from "@/entry/DetailsCard";
import { isSynced, titleOf } from "@/entry/describe";
import {
  customFields,
  useDescriptionField,
  useDisplayNameField,
  useMailField,
  useNameField,
  useValidityFields,
  type TextField,
} from "@/entry/fields";
import { useCustomFieldLabels } from "@/entry/useCustomFieldLabels";
import { usePageView } from "@/layout/usePageView";
import { useSession } from "@/session/SessionGate";
import { refreshSession } from "@/session/queries";
import { PersonApplications } from "@/sessions/PersonApplications";

export function PersonPage({ id }: { id: string }) {
  const { t } = useTranslation();
  // These load together with the person, so that the names of fields don't show first.
  useCustomFieldLabels();
  return (
    <EntryPage
      type="person"
      id={id}
      missing={{
        title: t("people.missing"),
        text: t("people.missingText"),
        back: t("people.goToList"),
      }}
    >
      {(state) => <Person state={state} />}
    </EntryPage>
  );
}

function Person({ state }: { state: EntryState }) {
  const { t } = useTranslation();
  const { uuid } = useSession();
  const [{ tab = "details" }, setView] = usePageView();
  const [isEditing, setIsEditing] = useState(false);
  const { entry: person } = state;
  const title = titleOf(person);
  const isManagedElsewhere = isSynced(person);
  return (
    <>
      <EntryHeader
        type="person"
        state={state}
        title={title}
        subtitle={person.texts.spn}
        badge={
          isManagedElsewhere ? (
            <Badge>{t("entries.managedElsewhere")}</Badge>
          ) : (
            <ValidityBadge
              // New dates are compared to the time at which they were saved.
              key={`${person.texts.account_valid_from} ${person.texts.account_expire}`}
              entry={person}
            />
          )
        }
        canDelete={!isManagedElsewhere && !isEditing && person.uuid !== uuid}
        texts={{ deleteText: t("people.deleteText"), deleteDenied: t("people.deleteDenied") }}
      />
      <Tabs value={tab} onValueChange={(next: string) => setView({ tab: next })}>
        <TabsList>
          <TabsTrigger value="details">{t("entries.details")}</TabsTrigger>
          <TabsTrigger value="groups">{t("groups.title")}</TabsTrigger>
          <TabsTrigger value="credentials">{t("credentials.title")}</TabsTrigger>
          <TabsTrigger value="applications">{t("applications.title")}</TabsTrigger>
        </TabsList>
        {/* Changes that are not saved stay in the form. */}
        <TabsContent value="details" keepMounted className="data-hidden:hidden">
          <Details state={state} isSynced={isManagedElsewhere} onEditing={setIsEditing} />
        </TabsContent>
        <TabsContent value="groups">
          <GroupsCard
            entry={person}
            title={title}
            texts={{
              description: t("groups.ofEntry", { name: title }),
              denied: t("groups.ofPersonDenied"),
              removeText: t("groups.removeText"),
            }}
          />
        </TabsContent>
        <TabsContent value="credentials">
          <ResetCard state={state} title={title} />
        </TabsContent>
        <TabsContent value="applications">
          <PersonApplications state={state} title={title} />
        </TabsContent>
      </Tabs>
    </>
  );
}

function Details({
  state: { entry: person, isCurrent },
  isSynced: isManagedElsewhere,
  onEditing,
}: {
  state: EntryState;
  isSynced: boolean;
  onEditing: (isEditing: boolean) => void;
}) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const session = useSession();
  const description = useDescriptionField();
  const fields = [
    useDisplayNameField(),
    useNameField({ label: t("profile.username"), hint: t("people.usernameHint") }),
    { attribute: "legalname", label: t("people.legalName") } satisfies TextField,
    useMailField(t("profile.mailHint")),
    ...(person.texts.description ? [description] : []),
    ...useValidityFields(t("people.validUntilHint")),
    ...customFields(person.customFields, useCustomFieldLabels()),
  ];
  return (
    <DetailsCard
      entry={person}
      isCurrent={isCurrent}
      title={t("entries.details")}
      fields={fields}
      fixed={t("entries.fixed")}
      refused={t("entries.refused")}
      notice={isManagedElsewhere ? t("people.synced") : undefined}
      onSaved={(saved) => {
        if (saved.uuid === session.uuid) {
          // It has the names too. The person was saved, even if this fails.
          refreshSession(client).catch(() => null);
        }
      }}
      onEditing={onEditing}
    >
      <UuidDetail uuid={person.uuid} />
    </DetailsCard>
  );
}
