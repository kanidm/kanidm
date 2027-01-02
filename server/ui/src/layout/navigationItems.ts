import {
  ArrowRightLeftIcon,
  BotIcon,
  KeyIcon,
  LayersIcon,
  LayoutGridIcon,
  ListPlusIcon,
  MonitorIcon,
  MonitorSmartphoneIcon,
  Settings2Icon,
  UserIcon,
  UsersIcon,
} from "lucide-react";
import { useTranslation } from "react-i18next";

/** Every page that the main menu can have, for the user and for administrators. */
export function useNavigationItems() {
  const { t } = useTranslation();
  return {
    own: [
      { to: "/", label: t("applications.title"), icon: LayoutGridIcon },
      { to: "/profile", label: t("profile.title"), icon: UserIcon },
      { to: "/credentials", label: t("credentials.title"), icon: KeyIcon },
      { to: "/sessions", label: t("sessions.title"), icon: MonitorSmartphoneIcon },
    ],
    administration: [
      { to: "/people", label: t("people.title"), icon: UsersIcon },
      { to: "/groups", label: t("groups.title"), icon: LayersIcon },
      { to: "/oauth2-clients", label: t("clients.title"), icon: MonitorIcon },
      { to: "/service-accounts", label: t("accounts.title"), icon: BotIcon },
      { to: "/custom-fields", label: t("fields.title"), icon: ListPlusIcon },
      { to: "/provisioning", label: t("provisioning.title"), icon: ArrowRightLeftIcon },
      { to: "/settings", label: t("settings.title"), icon: Settings2Icon },
    ],
  } as const;
}
