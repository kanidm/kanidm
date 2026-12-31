import { useState } from "react";
import { useTranslation } from "react-i18next";
import { endLogin, type Application, type Login } from "@/api/sessions";
import { Row, RowsCard } from "@/administration/RowsCard";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/entry/dates";
import { useSession, useSignOut } from "@/session/SessionGate";
import { EndDialog } from "./EndDialog";
import { useApplicationName } from "./texts";

/** Where the user is signed in to this site. */
export function LoginsCard({ logins, onEnd }: { logins: Login[]; onEnd: (login: Login) => void }) {
  const { t } = useTranslation();
  const { session_id } = useSession();
  return (
    <RowsCard
      title={t("sessions.logins")}
      description={t("sessions.loginsDescription")}
      button={null}
      none={logins.length === 0 && t("sessions.noLogins")}
    >
      {logins.map((login) => {
        const signedInAt = formatDateTime(new Date(login.signedInAt));
        const isCurrent = login.id === session_id;
        return (
          <Row
            key={login.id}
            title={isCurrent ? t("sessions.thisBrowser") : t("sessions.otherDevice")}
            text={
              <>
                <p>{t("sessions.signedIn", { date: signedInAt })}</p>
                <p>
                  {login.expiresAt === null
                    ? t("sessions.noEnd")
                    : t("sessions.until", { date: formatDateTime(new Date(login.expiresAt)) })}
                </p>
              </>
            }
            badge={isCurrent ? { children: t("sessions.current") } : undefined}
          >
            <Button
              variant="remove"
              aria-label={t("sessions.endLoginNamed", { date: signedInAt })}
              onClick={() => onEnd(login)}
            >
              {t("actions.signOut")}
            </Button>
          </Row>
        );
      })}
    </RowsCard>
  );
}

/** Confirms that a login ends, and with it what the user opened from there. */
export function EndLoginDialog({
  login,
  applications,
  onClose,
}: {
  login: Login;
  applications: Application[];
  onClose: () => void;
}) {
  const { t, i18n } = useTranslation();
  const { uuid, session_id } = useSession();
  const nameOf = useApplicationName();
  const signOut = useSignOut();
  // The list can lose them while this is open, and can get others.
  const current = applications.filter((other) => other.login === login.id).map(nameOf);
  const [names, setNames] = useState(() => [...new Set(current)]);
  if (current.some((name) => !names.includes(name))) {
    setNames([...new Set([...names, ...current])]);
  }
  const isCurrent = login.id === session_id;
  const list = new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(names);
  return (
    <EndDialog
      title={isCurrent ? t("sessions.endCurrentTitle") : t("sessions.endLoginTitle")}
      description={[
        names.length > 0
          ? t("sessions.endLoginText", { applications: list })
          : t("sessions.endLoginAlone"),
        t("sessions.later"),
      ].join(" ")}
      // Signing out also removes the cookies of this browser.
      change={() => (isCurrent ? signOut() : endLogin(uuid, login.id))}
      refused={t("sessions.refused")}
      isOwn
      onClose={onClose}
    />
  );
}
