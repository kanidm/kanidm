import { useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { InvalidResponseError, ServerUnreachableError } from "@/api/request";
import { createDestination, type AddressPolicy } from "@/api/scimOutbound";
import { ActionDialog } from "@/administration/ActionDialog";
import { Field, SelectField } from "@/components/Field";
import { MAX_NAME, domainsIn, isDomain, serviceAddress } from "./describe";
import { usePolicyTexts } from "./texts";

/** Creates a destination that is turned off, and goes to its page. */
export function NewDestinationDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const texts = usePolicyTexts();
  const [enteredName, setName] = useState("");
  const [address, setAddress] = useState("");
  const [hasEmails, setHasEmails] = useState(false);
  const [isManaged, setIsManaged] = useState(false);
  const [enteredDomains, setDomains] = useState("");
  const [isLimited, setIsLimited] = useState(false);
  // It may exist. Nothing can remove a second one, so the user has to look at the list first.
  const [isLost, setIsLost] = useState(false);
  const name = enteredName.trim();
  const endpoint = serviceAddress(address);
  const domains = domainsIn(enteredDomains);
  const policy: AddressPolicy = hasEmails
    ? {
        username_format: "email",
        allowed_domains: domains,
        email_mode: isManaged ? "managed_aliases" : "contacts",
        one_per_person_per_domain: isLimited,
      }
    : {
        username_format: "unrestricted",
        allowed_domains: [],
        email_mode: "contacts",
        one_per_person_per_domain: false,
      };
  const domainProblem = () => {
    if (!hasEmails) {
      return null;
    }
    if (isManaged && domains.length === 0) {
      return t("provisioning.enterDomains");
    }
    return domains.every(isDomain) ? null : t("provisioning.badDomains");
  };
  const checkAddress = () => {
    if (!address.trim()) {
      return t("provisioning.enterServiceAddress");
    }
    return endpoint === null ? t("provisioning.badAddress") : null;
  };
  const create = async () => {
    try {
      return await createDestination({ name, endpoint: endpoint ?? "", policy });
    } catch (error) {
      setIsLost(error instanceof ServerUnreachableError || error instanceof InvalidResponseError);
      throw error;
    }
  };
  return (
    <ActionDialog
      title={t("provisioning.new")}
      description={t("provisioning.newText")}
      action={t("entries.create")}
      check={() => ({
        name: name ? null : t("credentials.enterName"),
        address: checkAddress(),
        domains: domainProblem(),
      })}
      change={create}
      isReady={isLost ? "never" : true}
      done={t("entries.created")}
      refused={t("provisioning.newRefused")}
      unconfirmed={t("entries.maybeCreated", { name })}
      onDone={(id) =>
        // The dialog keeps the user here until this is done.
        navigate({ to: "/provisioning/$id", params: { id }, ignoreBlocker: true })
      }
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <>
          <Field
            label={t("entries.name")}
            hint={t("provisioning.nameHint")}
            error={problems["name"]}
            name="name"
            autoComplete="off"
            maxLength={MAX_NAME}
            readOnly={isPending}
            value={enteredName}
            onChange={({ target }) => setName(target.value)}
          />
          <Field
            label={t("provisioning.serviceAddress")}
            hint={t("provisioning.serviceAddressHint")}
            error={problems["address"]}
            name="address"
            inputMode="url"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            readOnly={isPending}
            value={address}
            onChange={({ target }) => setAddress(target.value)}
          />
          <SelectField
            label={t("provisioning.usernames")}
            hint={t("provisioning.usernamesHint")}
            name="usernames"
            disabled={isPending}
            options={[
              { value: "unrestricted", label: texts.username_format.unrestricted },
              { value: "email", label: texts.username_format.email },
            ]}
            value={policy.username_format}
            onChange={({ target }) => setHasEmails(target.value === "email")}
          />
          {hasEmails && (
            <>
              <SelectField
                label={t("provisioning.extra")}
                hint={t("provisioning.extraHint")}
                name="extra"
                disabled={isPending}
                options={[
                  { value: "contacts", label: texts.email_mode.contacts },
                  { value: "managed_aliases", label: texts.email_mode.managed_aliases },
                ]}
                value={policy.email_mode}
                onChange={({ target }) => setIsManaged(target.value === "managed_aliases")}
              />
              <Field
                label={t("provisioning.allowedDomains")}
                hint={
                  isManaged ? t("provisioning.domainsHint") : t("provisioning.domainsHintOptional")
                }
                error={problems["domains"]}
                name="domains"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                readOnly={isPending}
                value={enteredDomains}
                onChange={({ target }) => setDomains(target.value)}
              />
              <SelectField
                label={t("provisioning.limit")}
                name="limit"
                disabled={isPending}
                options={[
                  { value: "no", label: texts.one_per_person_per_domain.no },
                  { value: "yes", label: texts.one_per_person_per_domain.yes },
                ]}
                value={isLimited ? "yes" : "no"}
                onChange={({ target }) => setIsLimited(target.value === "yes")}
              />
            </>
          )}
        </>
      )}
    </ActionDialog>
  );
}
