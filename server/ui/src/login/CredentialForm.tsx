import { cn } from "cn";
import { useEffect, useRef, useState, type ReactNode, type SubmitEvent } from "react";
import { useTranslation } from "react-i18next";
import { Field } from "@/components/Field";
import { NOTE_ID } from "./FailureNote";
import type { LoginOptions, LoginState } from "./LoginFlow";

interface Props {
  state: LoginState;
  purpose: LoginOptions["purpose"];
  /** The code to ask for below the password. The server asks for it first. */
  code: "totp" | "backupcode" | null;
  /** The ID of a text that says what to enter. */
  describedBy?: string;
  /** Tells password managers which password to offer. */
  username: string;
  onSubmit: (values: { code: string; password: string }) => void;
  /** The buttons, including the one that submits the form. */
  children: ReactNode;
}

/**
 * A password, with a code if the account needs one. The values are only in the fields and in the
 * call of `onSubmit`, and the fields are cleared after every attempt.
 */
export function CredentialForm({
  state,
  purpose,
  code,
  describedBy,
  username,
  onSubmit,
  children,
}: Props) {
  const { t } = useTranslation();
  const form = useRef<HTMLFormElement>(null);
  const [errors, setErrors] = useState<{ password?: string; code?: string }>({});
  const { failure, waitingFor } = state;

  useEffect(() => focusField(form.current, "password"), []);

  useEffect(() => {
    if (failure) {
      form.current?.reset();
      focusField(form.current, "password");
    }
  }, [failure]);

  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const read = (name: string) => {
      const value = data.get(name);
      return typeof value === "string" ? value : "";
    };
    const password = read("password");
    // Authenticator apps show codes with a space.
    const codeValue = read("code").replaceAll(/\s/g, "");
    const isCodeValid = !code || (code === "totp" ? /^\d{6,8}$/ : /./).test(codeValue);

    setErrors({
      ...(!password && { password: t("login.enterPassword") }),
      ...(!isCodeValid && {
        code: code === "totp" ? t("login.enterCode") : t("login.enterBackupCode"),
      }),
    });
    if (isCodeValid && password) {
      onSubmit({ code: codeValue, password });
    } else {
      focusField(event.currentTarget, password ? "code" : "password");
    }
  };

  const isWaiting = waitingFor !== null;
  const description = failure ? NOTE_ID : describedBy;
  return (
    <form
      ref={form}
      noValidate
      onSubmit={submit}
      className={cn("flex flex-col", purpose === "unlock" ? "gap-4" : "gap-4.5")}
    >
      <input name="username" autoComplete="username" defaultValue={username} readOnly hidden />
      <Field
        label={t("login.password")}
        error={errors.password}
        aria-describedby={description}
        name="password"
        type="password"
        autoComplete="current-password"
        readOnly={isWaiting}
      />
      {code === "totp" && (
        <Field
          label={t("login.code")}
          error={errors.code}
          aria-describedby={description}
          name="code"
          inputMode="numeric"
          autoComplete="one-time-code"
          placeholder={purpose === "unlock" ? undefined : t("login.codePlaceholder")}
          readOnly={isWaiting}
          className="font-mono text-sm"
        />
      )}
      {code === "backupcode" && (
        <Field
          label={t("login.backupCode")}
          error={errors.code}
          aria-describedby={description}
          name="code"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          readOnly={isWaiting}
          className="font-mono text-sm"
        />
      )}
      {children}
    </form>
  );
}

function focusField(form: HTMLFormElement | null, name: string): void {
  form?.querySelector<HTMLInputElement>(`input[name="${name}"]`)?.focus();
}
