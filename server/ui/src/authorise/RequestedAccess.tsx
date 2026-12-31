import { cn } from "cn";
import {
  ChevronDownIcon,
  KeyIcon,
  MailIcon,
  UserIcon,
  UsersIcon,
  type LucideIcon,
} from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { SeenItem } from "@/api/authorise";
import { Button } from "@/components/ui/button";

const ICONS: Record<SeenItem, LucideIcon> = {
  name: UserIcon,
  email: MailIcon,
  groups: UsersIcon,
  sshKeys: KeyIcon,
};

/**
 * What an application asks for. The scopes that this client doesn't know and the addresses of the
 * resources mean little to most people, so they can be closed, but their number is always shown.
 */
export function RequestedAccess({
  title,
  seen,
  email = null,
  other,
  resources,
  isOpenAtFirst,
}: {
  title: string;
  seen: SeenItem[];
  email?: string | null;
  other: string[];
  resources: string[];
  isOpenAtFirst: boolean;
}) {
  const { t } = useTranslation();
  const [isOpen, setIsOpen] = useState(isOpenAtFirst);
  const id = useId();
  const names: Record<SeenItem, string> = {
    name: t("consent.name"),
    email: t("consent.email"),
    groups: t("consent.groups"),
    sshKeys: t("consent.sshKeys"),
  };
  const scopes = t("consent.scopes", { count: other.length });
  const count = resources.length;
  const summary =
    count === 0
      ? scopes
      : other.length === 0
        ? t("consent.usedAt", { count })
        : t("consent.scopesAndAddresses", {
            scopes,
            addresses: t("consent.addresses", { count }),
          });
  return (
    <div className="rounded-md border wrap-anywhere">
      <div className="flex flex-col gap-2 px-4 py-3.5">
        <h2 id={`${id}-seen`} className="font-semibold">
          {title}
        </h2>
        <ul aria-labelledby={`${id}-seen`} className="flex flex-col gap-2.5">
          {seen.map((item) => {
            const Icon = ICONS[item];
            return (
              <li key={item} className="flex gap-3">
                <Icon
                  className="mt-0.5 size-4.5 flex-none text-muted-foreground"
                  strokeWidth={1.8}
                  aria-hidden
                />
                <span className="min-w-0">
                  {names[item]}
                  {item === "email" && email && (
                    <span className="block text-muted-foreground"> {email}</span>
                  )}
                </span>
              </li>
            );
          })}
        </ul>
      </div>
      {(other.length > 0 || resources.length > 0) && (
        <div className="border-t">
          <Button
            variant="link"
            className="w-full justify-between gap-3 border-0 px-4 py-2 text-left whitespace-normal"
            aria-expanded={isOpen}
            aria-controls={`${id}-more`}
            onClick={() => setIsOpen(!isOpen)}
          >
            {summary}
            <ChevronDownIcon
              className={cn("size-4.5 flex-none", isOpen && "rotate-180")}
              strokeWidth={1.8}
              aria-hidden
            />
          </Button>
          <div id={`${id}-more`} hidden={!isOpen}>
            <div className="flex flex-col gap-3 px-4 pt-1 pb-3.5">
              {other.length > 0 && (
                <Named title={t("consent.other")} className="flex-wrap gap-1.5">
                  {other.map((scope) => (
                    <li key={scope} className="rounded-sm bg-secondary px-2 py-0.5">
                      {scope}
                    </li>
                  ))}
                </Named>
              )}
              {resources.length > 0 && (
                <Named title={t("consent.resource")} className="flex-col gap-1">
                  {resources.map((resource) => (
                    <li key={resource}>
                      <Address>{resource}</Address>
                    </li>
                  ))}
                </Named>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/** A list of technical names, with a title. */
function Named({
  title,
  className,
  children,
}: {
  title: string;
  className: string;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1.5">
      <p id={id} className="text-muted-foreground">
        {title}
      </p>
      <ul aria-labelledby={id} className={cn("flex font-mono text-sm", className)}>
        {children}
      </ul>
    </div>
  );
}

/** The whole address of a resource. The name of the server stands out from the rest. */
function Address({ children }: { children: string }) {
  const [, scheme, server, rest] = /^([a-z][a-z0-9+.-]*:\/\/)?([^/?]*)(.*)$/is.exec(children) ?? [];
  return (
    <bdi dir="ltr" className="text-muted-foreground">
      {scheme}
      <span className="text-foreground">{server}</span>
      {rest}
    </bdi>
  );
}
