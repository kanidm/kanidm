import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { ErrorNote, Note } from "@/layout/Note";
import { useLeaveConfirmation } from "@/session/useLeaveConfirmation";
import type { CredentialEditor, EditorState } from "./CredentialEditor";
import { CredentialSections, Requirement, type DialogName } from "./Sections";
import type { Summary } from "./changes";
import {
  BackupCodesDialog,
  ConfirmDialog,
  PasskeyDialog,
  PasswordDialog,
  SshKeyDialog,
  TotpDialog,
} from "./dialogs";

interface Props {
  editor: CredentialEditor;
  state: Extract<EditorState, { name: "open" }>;
  /** The user does not want their changes any more. */
  onDiscard: () => void;
  /** More sections. */
  children?: ReactNode;
}

/** Credentials that the user can change. Leaving asks before it loses any changes. */
export function OpenEditor({ editor, state, onDiscard, children }: Props) {
  const { t } = useTranslation();
  const { status, hasChanges, isUnsure, isSaving, isPreparing, hasUnseenCodes, error } = state;
  const [dialog, setDialog] = useState<DialogName | "discard" | null>(null);
  const close = () => setDialog(null);
  const leave = useLeaveConfirmation(hasChanges);
  const check = async (button: Element) => {
    await editor.check();
    const next = editor.getState();
    const { activeElement, body } = document;
    if (
      next.name === "open" &&
      !next.hasChanges &&
      (activeElement === button || activeElement === body)
    ) {
      // The button goes, but the user can have moved on.
      document.querySelector<HTMLElement>("h1")?.focus();
    }
  };
  return (
    <>
      {/* Nothing can change while the server saves. */}
      <div className="flex flex-col gap-5" inert={isSaving}>
        <CredentialSections
          status={status}
          onOpen={setDialog}
          onChange={(change) => editor.apply(change)}
        />
        {children}
      </div>
      {/* These have to be visible where the user saves. */}
      <div className="sticky bottom-4 flex flex-col gap-2.5 empty:hidden">
        <Requirement warnings={status.warnings} />
        {error !== null && <ErrorNote error={error} />}
        {hasUnseenCodes && <Note>{t("credentials.backupCodes.notShown")}</Note>}
        {state.hasAnotherChange && <Note>{t("credentials.changes.another")}</Note>}
        {(status.isDirty || isUnsure) && (
          <div className="flex flex-wrap items-center gap-3 rounded-xl border bg-card px-5 py-3.5 shadow-floating">
            <output className="flex-[1_1_12.5rem]">
              <span className="block font-semibold">{t("credentials.changes.title")}</span>
              <ChangeSummary changes={state.changes} />
              {isUnsure && (
                <span className="block text-muted-foreground">
                  {t("credentials.changes.unsure")}
                </span>
              )}
            </output>
            <Button variant="outline" disabled={isSaving} onClick={() => setDialog("discard")}>
              {t("credentials.discard.action")}
            </Button>
            {/* The user can only save what they have seen. */}
            <Button
              focusableWhenDisabled
              disabled={
                isSaving || isPreparing || (!isUnsure && (hasUnseenCodes || !status.canCommit))
              }
              onClick={({ currentTarget }) =>
                void (isUnsure ? check(currentTarget) : editor.save())
              }
            >
              {isUnsure && t("credentials.changes.check")}
              {!isUnsure && (isSaving ? t("actions.saving") : t("credentials.changes.save"))}
            </Button>
          </div>
        )}
      </div>
      {dialog && dialog !== "discard" && (
        <EditorDialog name={dialog} editor={editor} state={state} onClose={close} />
      )}
      {leave && isSaving && (
        <ConfirmDialog
          key="saving"
          title={t("credentials.leaveSaving.title")}
          description={t("credentials.leaveSaving.description")}
          action={t("credentials.leaveSaving.action")}
          cancel={t("credentials.leaveSaving.stay")}
          onClose={leave.stay}
          onConfirm={leave.confirm}
        />
      )}
      {(leave || dialog === "discard") && !isSaving && (
        <ConfirmDialog
          key="discard"
          title={t("credentials.discard.title")}
          description={t("credentials.discard.description")}
          action={t("credentials.discard.action")}
          cancel={t("credentials.discard.keep")}
          onClose={leave?.stay ?? close}
          onConfirm={leave?.confirm ?? onDiscard}
        />
      )}
    </>
  );
}

function EditorDialog({
  name,
  editor,
  state: { status },
  onClose,
}: Pick<Props, "editor" | "state"> & { name: DialogName; onClose: () => void }) {
  const { t } = useTranslation();
  const common = { editor, onClose };
  switch (name) {
    case "passkey":
      return <PasskeyDialog {...common} isAttested={false} />;
    case "attestedPasskey":
      return <PasskeyDialog {...common} isAttested />;
    case "password":
      return (
        <PasswordDialog
          {...common}
          kind="password"
          username={status.spn}
          title={
            status.primary
              ? t("credentials.password.changeTitle")
              : t("credentials.password.addTitle")
          }
        />
      );
    case "unixPassword":
      return (
        <PasswordDialog
          {...common}
          kind="unixpassword"
          username={status.spn}
          title={
            status.unixPassword ? t("credentials.unix.changeTitle") : t("credentials.unix.setTitle")
          }
        />
      );
    case "removePassword":
      return (
        <ConfirmDialog
          title={t("credentials.password.removeTitle")}
          description={t("credentials.password.removeDescription")}
          action={t("actions.remove")}
          cancel={t("actions.cancel")}
          onClose={onClose}
          onConfirm={() => {
            onClose();
            void editor.apply("primaryremove");
          }}
        />
      );
    case "totp":
      return <TotpDialog {...common} names={status.primary?.totp ?? []} />;
    case "backupCodes":
      return <BackupCodesDialog {...common} />;
    case "sshKey":
      return <SshKeyDialog {...common} names={Object.keys(status.sshKeys)} />;
  }
}

function ChangeSummary({ changes }: { changes: Summary }) {
  const { t } = useTranslation();
  const describe = ({ kind, count }: Summary[number]): string => {
    switch (kind) {
      case "passkeysAdded":
        return t("credentials.changes.passkeysAdded", { count });
      case "passkeysRemoved":
        return t("credentials.changes.passkeysRemoved", { count });
      case "passwordAdded":
        return t("credentials.changes.passwordAdded");
      case "passwordChanged":
        return t("credentials.changes.passwordChanged");
      case "passwordRemoved":
        return t("credentials.changes.passwordRemoved");
      case "totpAdded":
        return t("credentials.changes.totpAdded", { count });
      case "totpRemoved":
        return t("credentials.changes.totpRemoved", { count });
      case "backupCodesCreated":
        return t("credentials.changes.backupCodesCreated");
      case "backupCodesRemoved":
        return t("credentials.changes.backupCodesRemoved");
      case "sshKeysAdded":
        return t("credentials.changes.sshKeysAdded", { count });
      case "sshKeysRemoved":
        return t("credentials.changes.sshKeysRemoved", { count });
      case "unixPasswordChanged":
        return t("credentials.changes.unixPasswordChanged");
      case "unixPasswordRemoved":
        return t("credentials.changes.unixPasswordRemoved");
    }
  };
  return (
    <span className="block text-muted-foreground first-letter:uppercase">
      {changes.map(describe).join(", ")}
    </span>
  );
}

/** Why the credential session ended. */
export function useEndText(): (
  reason: Extract<EditorState, { name: "ended" }>["reason"],
) => string {
  const { t } = useTranslation();
  return (reason) => {
    switch (reason) {
      case "timeout":
        return t("credentials.timeout");
      case "linkTaken":
        return t("credentials.linkTaken");
      case "changedElsewhere":
        return t("credentials.changedElsewhere");
      case "unconfirmed":
        return t("credentials.unconfirmed");
    }
  };
}
