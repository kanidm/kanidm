import { useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { invalidPartOf, type ImageName } from "@/api/branding";
import { ApiError } from "@/api/request";
import { ActionDialog } from "@/administration/ActionDialog";
import logo from "@/assets/logo.svg";
import { Button } from "@/components/ui/button";
import { Detail } from "@/entry/DetailsCard";
import { InfoNote, Note } from "@/layout/Note";
import { IsolatedText } from "./IsolatedText";
import { LostNote } from "./LostNote";
import { PageChoice, PreviewFigures } from "./PreviewPages";
import { Thumbnail } from "./Thumbnail";
import type { Gate } from "./access";
import type { Confirmation, Model } from "./model";
import { useSite } from "./site";
import { useCannotText, useChangeTexts, useImageTexts } from "./texts";
import { THEME_SIZE, affectedPages, lookOfDesign, type Design } from "./theme";

interface PageProps {
  /** Whether the user can confirm this now, or why not. */
  gate: Gate;
  onRetryGate: () => void;
  /** The earlier requests without an answer. */
  lost: Model["lost"];
  /** Publishes or resets. This only fails if the server has refused it. */
  onSend: () => Promise<void>;
  onClose: () => void;
}

interface SaveProps extends PageProps {
  confirm: Confirmation;
  title: string;
  description: string;
  action: string;
  isDestructive?: boolean;
  /** What the user confirms. */
  children: ReactNode;
}

/** Publish or reset the branding. The page says what becomes of it, unless the server refuses it. */
function SaveDialog({
  confirm,
  gate,
  onRetryGate,
  lost,
  onSend,
  description,
  children,
  ...dialog
}: SaveProps) {
  const { t } = useTranslation();
  const hasSent = useRef(false);
  const cannotText = useCannotText();
  const { isStale } = confirm;
  // The dialog already has an error if the server has refused it.
  const StaleNote = confirm.hasFailed ? InfoNote : Note;
  const isPublishing = confirm.kind === "publish";
  const hasPictures =
    confirm.kind === "publish" && Object.values(confirm.draft.design.images).some(Boolean);
  const explain = (error: Error) => {
    if (!(error instanceof ApiError)) {
      return null;
    }
    if (error.code === "temporarilyunavailable") {
      // The server only says this about publishing, as its upgrade doesn't matter for a reset.
      return isPublishing ? t("branding.save.notReady") : t("branding.reset.invalid");
    }
    if (invalidPartOf(error)?.field === "format") {
      return t("branding.publish.otherFormat");
    }
    switch (error.status) {
      case 403:
        return isStale ? t("branding.notice.refused") : null;
      case 413:
        return [
          t("branding.save.tooLarge", { most: THEME_SIZE }),
          ...(hasPictures ? [t("branding.publish.smaller")] : []),
          ...(isPublishing ? [t("branding.publish.kept")] : []),
        ].join(" ");
      case 415:
        return t("branding.save.otherType");
      default:
        return null;
    }
  };
  return (
    <ActionDialog
      {...dialog}
      // It would be about what the user can't confirm any more.
      description={isStale ? "" : description}
      isLong
      step={isStale ? "stale" : undefined}
      isReady={isStale || gate === "readOnly" ? "never" : gate === "send" || gate === "unlock"}
      returnFocus={() => (hasSent.current ? whatToDoNext() : null)}
      change={() => {
        hasSent.current = true;
        return onSend();
      }}
      refused={t("branding.save.refused")}
      invalid={
        isPublishing
          ? `${t("branding.publish.invalidAny")} ${t("branding.publish.kept")}`
          : t("branding.reset.invalid")
      }
      explain={explain}
      onDone={() => undefined}
    >
      {() =>
        isStale ? (
          <>
            <StaleNote>{t("branding.save.stale")}</StaleNote>
            <LostNote lost={lost} />
          </>
        ) : (
          <>
            {(gate === "noAccess" || gate === "noBranding") && (
              <Note>
                <p>
                  {gate === "noAccess"
                    ? t("branding.save.noAccess")
                    : t("branding.save.noBranding")}
                </p>
                <Button
                  variant="outline"
                  className="mt-2 justify-self-start"
                  onClick={({ currentTarget }) => {
                    // This button goes once the access is known. The next key must not confirm anything.
                    currentTarget
                      .closest("[role=dialog]")
                      ?.querySelector<HTMLElement>("[data-slot=dialog-title]")
                      ?.focus();
                    onRetryGate();
                  }}
                >
                  {t("actions.retry")}
                </Button>
              </Note>
            )}
            {gate === "cannot" && <Note>{cannotText([confirm.kind])}</Note>}
            {gate === "readOnly" && <Note>{t("editing.readOnlyHint")}</Note>}
            <LostNote lost={lost} />
            {children}
            {/* Beside the button that waits for it, where there is space, so that the dialog keeps its
                height and nothing moves. Screen readers only announce changes, so this is always
                there. */}
            <output className="text-muted-foreground max-md:empty:absolute md:-mb-14 md:h-10 md:w-56 md:text-sm">
              {gate === "loading" && t("branding.save.checking")}
            </output>
          </>
        )
      }
    </ActionDialog>
  );
}

/** Where the page now says what the user has to do, if it does. */
function whatToDoNext(): HTMLElement | null {
  const control = document.querySelector<HTMLElement>("main [data-load], main [data-rejected]");
  // It gets the focus without that, and can be far away from the button that opened the dialog.
  control?.scrollIntoView({ block: "center" });
  return control;
}

/** Confirm what everybody is going to see. */
export function PublishDialog({
  confirm,
  ...page
}: PageProps & { confirm: Extract<Confirmation, { kind: "publish" }> }) {
  const { t } = useTranslation();
  const { from, draft, hasFailed } = confirm;
  const { design, palette } = draft;
  const changes = useChangeTexts()(from.design, design);
  const pages = affectedPages(from.design, design);
  const [chosen, setChosen] = useState(pages[0]);
  const shownPage = chosen && pages.includes(chosen) ? chosen : pages[0];
  const site = useSite();
  const fallbacks = useFallbackTexts(design, site.siteImage !== null);
  const look = lookOfDesign(design, palette);
  return (
    <SaveDialog
      {...page}
      confirm={confirm}
      title={t("branding.publish.title")}
      description={t("branding.publish.text")}
      action={t("branding.changes.publish")}
    >
      {!hasFailed && shownPage && (
        <section aria-label={t("branding.preview.title")} className="flex flex-col gap-3">
          <PageChoice pages={pages} value={shownPage} onChange={setChosen} />
          <div className="flex flex-wrap items-start gap-2.5">
            <PreviewFigures
              page={shownPage}
              presentation={{ ...site, look }}
              theme="light"
              place="dialog"
            />
          </div>
        </section>
      )}
      <dl>
        {/* This is the only place that shows where the branding is going to be. */}
        <Detail name={t("branding.publish.address")}>{window.location.origin}</Detail>
        <Detail name={t("branding.publish.changes")}>
          {changes.length === 0 && t("branding.publish.invisible")}
          <ul className="flex flex-col gap-1.5">
            {changes.map(({ part, text, image }) => (
              <li key={part} className="flex items-center gap-2.5">
                {image && look.images[image] && (
                  <Thumbnail
                    name={image}
                    source={look.images[image]}
                    palette={palette}
                    surface={look.surface}
                    className="h-10 w-13"
                  />
                )}
                <span className="min-w-0">
                  <IsolatedText>{text}</IsolatedText>
                </span>
              </li>
            ))}
          </ul>
        </Detail>
        {!hasFailed && fallbacks.length > 0 && (
          <Detail name={t("branding.publish.notSet")}>{fallbacks.join("\n")}</Detail>
        )}
        <Detail name={t("branding.save.others")}>{t("branding.save.othersText")}</Detail>
      </dl>
    </SaveDialog>
  );
}

/** What people see in place of each picture that is not set. */
function useFallbackTexts({ images, layout, isWelcoming }: Design, hasSiteImage: boolean) {
  const { t } = useTranslation();
  const texts = useImageTexts();
  const isSplit = layout === "split";
  const isUnset = (name: ImageName) => !images[name];
  const byLogo: ImageName[] = [
    "sidebar_mark",
    ...(isSplit ? (["sign_in", "sign_in_compact"] as const) : []),
  ];
  const belowLogo: ImageName[] = ["help", "signed_out"];
  const namesOf = (pictures: ImageName[]) =>
    pictures
      .filter(isUnset)
      .map((name) => texts[name].name)
      .join(", ");
  const fallbacks: string[] = [];
  if (isUnset("logo")) {
    const image = texts.logo.name;
    fallbacks.push(
      hasSiteImage
        ? t("branding.publish.noLogoButImage", { image })
        : t("branding.publish.noLogo", { image }),
    );
  }
  if (isUnset("icon")) {
    fallbacks.push(t("branding.publish.noIcon", { image: texts.icon.name }));
  }
  if (byLogo.some(isUnset)) {
    fallbacks.push(t("branding.publish.noPicture", { images: namesOf(byLogo) }));
  }
  if (belowLogo.some(isUnset)) {
    fallbacks.push(t("branding.publish.onlyLogo", { images: namesOf(belowLogo) }));
  }
  if (isWelcoming && isUnset("sign_in_compact")) {
    const image = texts.sign_in_compact.name;
    fallbacks.push(t("branding.publish.noWelcomePicture", { image }));
  }
  return fallbacks;
}

/** Confirm that everybody is going to see the look of Kanidm again. */
export function ResetDialog({
  hasDraft,
  ...page
}: PageProps & { confirm: Confirmation; hasDraft: boolean }) {
  const { t } = useTranslation();
  const { siteImage } = useSite();
  return (
    <SaveDialog
      {...page}
      title={t("branding.reset.title")}
      description={[
        t("branding.reset.text"),
        // The server can't give back what it can't show.
        ...(page.confirm.from.branding.theme ? [t("branding.reset.exportFirst")] : []),
      ].join(" ")}
      action={t("branding.reset.action")}
      isDestructive
    >
      <div className="flex items-center gap-3.5">
        <img
          src={siteImage ?? logo}
          alt={siteImage ? t("branding.reset.siteImage") : t("branding.reset.logo")}
          className="h-16 w-19 shrink-0 rounded-md border bg-logo object-contain p-1.5"
        />
        <p>{t("branding.reset.logoText")}</p>
      </div>
      <dl>
        <Detail name={t("branding.publish.address")}>{window.location.origin}</Detail>
        {hasDraft && (
          <Detail name={t("branding.reset.draft")}>{t("branding.reset.draftText")}</Detail>
        )}
        <Detail name={t("branding.reset.stays")}>{t("branding.reset.staysText")}</Detail>
        <Detail name={t("branding.save.others")}>{t("branding.save.othersText")}</Detail>
      </dl>
    </SaveDialog>
  );
}
