import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useBlocker } from "@tanstack/react-router";
import {
  useEffect,
  useEffectEvent,
  useLayoutEffect,
  useMemo,
  useReducer,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useTranslation } from "react-i18next";
import {
  invalidPartOf,
  putBranding,
  type Branding,
  type ImageName,
  type InvalidBranding,
} from "@/api/branding";
import { Problem } from "@/administration/listParts";
import { OldNote } from "@/branding/BrandingCard";
import { ColoursCard } from "@/branding/ColoursCard";
import { ImageDialog, ImportDialog } from "@/branding/FileDialogs";
import { ImagesCard } from "@/branding/ImagesCard";
import { LayoutCards, LayoutFacts } from "@/branding/LayoutCards";
import { LostNote, WithOperationIds } from "@/branding/LostNote";
import { PreviewCard, Version } from "@/branding/PreviewCard";
import { PublishDialog, ResetDialog } from "@/branding/SaveDialogs";
import { isReadable } from "@/branding/colours";
import { greetingProblem } from "@/branding/greeting";
import {
  EMPTY_MODEL,
  canBegin,
  hasChanges,
  hasLoaded,
  reduce,
  requestOf,
  shownDraft,
  type Draft,
  type Event,
  type Model,
  type Server,
  type Write,
} from "@/branding/model";
import { outcomeOf } from "@/branding/outcome";
import { maySend } from "@/branding/permit";
import { loadBranding } from "@/branding/query";
import { isStillRejected, placeOf, type EditorTab } from "@/branding/rejected";
import { useRevalidateSite, useSite } from "@/branding/site";
import { useCannotText, usePendingText, useRejectedText } from "@/branding/texts";
import { useBrandingAccess } from "@/branding/useBrandingAccess";
import {
  changesOf,
  exportTheme,
  lookOfDesign,
  themeOf,
  type Changes,
  type Design,
} from "@/branding/theme";
import type { Access } from "@/branding/access";
import { Badge } from "@/components/Badge";
import { Card } from "@/components/Card";
import { useSay } from "@/components/Toast";
import { keepInView } from "@/components/keepInView";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ConfirmDialog } from "@/credentials/dialogs";
import { LockedNote } from "@/entry/ChangeError";
import { useWhenUnlocked } from "@/entry/useWhenUnlocked";
import { UnlockScope } from "@/login/UnlockEditing";
import { InfoNote } from "@/layout/Note";
import { WithOperationId, useErrorText } from "@/layout/errorText";
import { LoadError, LoadingCard } from "@/layout/PageStatus";
import { PageTitle } from "@/layout/PageTitle";
import { useLeaveConfirmation } from "@/session/useLeaveConfirmation";

/** How the site looks to everybody. */
export function BrandingPage() {
  const { t } = useTranslation();
  const say = useSay();
  const revalidateSite = useRevalidateSite();
  const client = useQueryClient();
  // Everything below follows from these, for as long as the page is open.
  const access = useBrandingAccess();
  const { branding, shown, view } = access;
  const isDenied = view === "denied";
  // This is here so that changes are not lost if something can't be loaded again.
  const [model, dispatch] = useReducer(reduce, EMPTY_MODEL);
  if (shown && !hasLoaded(model, shown)) {
    dispatch({ type: "loaded", ...shown });
  }
  const [rejected, setRejected] = useState<RejectedDesign | null>(null);
  const followAccess = useEffectEvent(() => {
    const event: Event = { type: "access", view };
    const next = reduce(model, event);
    if (next === model) {
      return;
    }
    dispatch(event);
    if (model.confirm && !next.confirm) {
      say(t("branding.denied"));
    }
  });
  // Nobody sees or presses anything in between.
  useLayoutEffect(() => followAccess());

  const cannotText = useCannotText();
  const canBeginWith = { publish: access.canEdit, reset: access.canReset };
  const begin = useWhenUnlocked(
    access.hasRights,
    (kind: Write["kind"]) =>
      canBeginWith[kind] ? dispatch({ type: "asked", kind }) : say(cannotText([kind])),
    isDenied,
  );
  const isShown = useRef(false);
  useEffect(() => {
    isShown.current = true;
    return () => {
      isShown.current = false;
    };
  }, []);
  // When the server has last said that a request took effect.
  const [savedAt, setSavedAt] = useState(0);
  const send = async () => {
    const write = model.confirm;
    const wanted = requestOf(model);
    // This is the only place that changes what everybody sees. What the page shows can be from before
    // the client began to ask again, so it does not count here.
    if (!write || !wanted || !maySend(client, write)) {
      return;
    }
    const { base, theme } = wanted;
    dispatch({ type: "sent" });
    setRejected(null);
    try {
      // What the answer has is not used, as only a read says what the server has. The dialog has all
      // of this loaded again after any request.
      await putBranding(base, theme);
      dispatch({ type: "saved" });
      setSavedAt(Date.now());
      void revalidateSite();
      // It would be about a page that the user does not see any more.
      if (isShown.current) {
        say(theme ? t("branding.published") : t("branding.reset.done"));
      }
    } catch (error) {
      const outcome = outcomeOf(error);
      dispatch(outcome);
      if (outcome.type !== "refused") {
        return;
      }
      const invalid = invalidPartOf(error);
      if (!invalid || !placeOf(invalid) || write.kind === "reset") {
        throw error;
      }
      // The page shows that beside its control.
      setRejected({ invalid, design: write.draft.design });
      dispatch({ type: "closed" });
    }
  };
  const loading = useMutation({
    // The answer goes the same way as that of any other read. This only says whether it came from here.
    mutationFn: () => loadBranding(client),
    gcTime: 0,
  });
  const load = () =>
    loading.mutate(undefined, {
      onSuccess: (isOwn) => {
        if (!isOwn) {
          // Another read has taken its place, so the user still has to do this.
          return;
        }
        const { activeElement, body } = document;
        if (activeElement === body || activeElement?.matches("[data-load]")) {
          // The button goes once this is known, but the user can have moved on.
          document.querySelector("h1")?.focus();
        }
        dispatch({ type: "read" });
        void revalidateSite();
        say(t("branding.save.loaded"));
      },
    });
  const forgetLoad = useEffectEvent(() => loading.reset());
  useLayoutEffect(() => {
    if (isDenied) {
      forgetLoad();
    }
  }, [isDenied]);
  const { server, confirm } = model;

  // Without an answer, the user has to know that before anything else.
  const isSending = model.sending !== null;
  useBlocker({ shouldBlockFn: () => isSending, enableBeforeUnload: () => isSending });
  // This page has the draft, whether it can show it now or not.
  const leave = useLeaveConfirmation(model.draft !== null);
  const dialogProps = {
    onRetryGate: access.onRetry,
    lost: model.lost,
    onSend: send,
    onClose: () => dispatch({ type: "closed" }),
  };

  let page: ReactNode;
  if (isDenied) {
    page = (
      <>
        <PageTitle>{t("branding.title")}</PageTitle>
        <Outcome model={model} hasAlert={false} />
        {model.draft && <InfoNote>{t("branding.deniedDraft")}</InfoNote>}
        <Card className="overflow-hidden p-0">
          <Problem
            texts={{ failed: t("branding.card.failed"), denied: t("branding.denied") }}
            isDenied
            error={null}
            onRetry={() => undefined}
          />
        </Card>
      </>
    );
  } else if (server && shown) {
    page = (
      <Editor
        model={model}
        server={server}
        access={access}
        isOld={
          branding.error !== null || model.mustLoad !== null || branding.dataUpdatedAt < savedAt
        }
        failure={
          branding.error && { error: branding.error, onRetry: () => void branding.refetch() }
        }
        loading={{ ...loading, onLoad: load }}
        rejected={rejected}
        onEvent={dispatch}
        onPublish={() => begin("publish")}
        onReset={() => begin("reset")}
      />
    );
  } else {
    page = (
      <>
        <PageTitle>{t("branding.title")}</PageTitle>
        <Outcome model={model} hasAlert={false} />
        {view === "failed" && access.error ? (
          <LoadError error={access.error} onRetry={access.onRetry} />
        ) : (
          <LoadingCard />
        )}
      </>
    );
  }
  return (
    <>
      {page}
      {/* What the user confirms stays, whatever becomes of the page. */}
      <UnlockScope isOver={isDenied}>
        {confirm?.kind === "publish" && (
          <PublishDialog {...dialogProps} gate={access.gate.publish} confirm={confirm} />
        )}
        {confirm?.kind === "reset" && (
          <ResetDialog
            {...dialogProps}
            gate={access.gate.reset}
            confirm={confirm}
            hasDraft={model.draft !== null}
          />
        )}
      </UnlockScope>
      {leave && <DiscardDialog onClose={leave.stay} onConfirm={leave.confirm} />}
    </>
  );
}

/** What the server did not accept, and what it was a part of. */
interface RejectedDesign {
  invalid: InvalidBranding;
  design: Design;
}

interface Loading {
  error: Error | null;
  isPending: boolean;
  onLoad: () => void;
}

interface EditorProps {
  model: Model;
  server: Server;
  access: Access & { accessError: Error | null; onRetry: () => void };
  /** Whether the server can have something else by now, as far as the page knows. */
  isOld: boolean;
  /** Why this could not be loaded again. */
  failure: { error: Error; onRetry: () => void } | null;
  /** Loads the branding again because the user has to do that. */
  loading: Loading;
  rejected: RejectedDesign | null;
  onEvent: (event: Event) => void;
  onPublish: () => void;
  onReset: () => void;
}

function Editor({
  model,
  server,
  access: { canEdit, canReset, note, accessError, onRetry },
  isOld,
  failure,
  loading,
  rejected: lastRejected,
  onEvent,
  onPublish,
  onReset,
}: EditorProps) {
  const { t } = useTranslation();
  const say = useSay();
  const cannotText = useCannotText();
  const site = useSite();
  const { branding } = server;
  const draft = shownDraft(model);
  const { design, palette } = draft;
  const isChanged = hasChanges(model);
  const isBlocked = !canBegin(model);
  const [dialog, setDialog] = useState<ImageName | "import" | "discard" | null>(null);
  const close = () => setDialog(null);
  const rejectedText = useRejectedText();
  const [tab, setTab] = useState<EditorTab>("colours");
  const [shownRejected, setShownRejected] = useState<RejectedDesign | null>(null);
  if (lastRejected !== shownRejected) {
    setShownRejected(lastRejected);
    setTab((lastRejected && placeOf(lastRejected.invalid)?.tab) ?? tab);
  }
  const isRejected =
    lastRejected && isStillRejected(lastRejected.invalid, lastRejected.design, design);
  const rejected = isRejected
    ? { field: lastRejected.invalid.field, text: rejectedText(lastRejected.invalid) }
    : null;

  const look = useMemo(() => lookOfDesign(design, palette), [design, palette]);
  const isBadPalette = design.palette !== null && !isReadable(design.palette);
  const greeting = design.isWelcoming ? design.greeting.trim() : "";
  const isBadGreeting = greeting !== "" && greetingProblem(greeting) !== null;

  const change = (next: Partial<Design>) => onEvent({ type: "edited", change: next });
  const exportPublished = (theme: NonNullable<Branding["theme"]>) => {
    download(`${window.location.hostname}-branding.json`, exportTheme(theme));
    say(isOld ? t("branding.stale.exported") : t("branding.export.done"));
  };

  const exportDraft = () => {
    download(`${window.location.hostname}-branding-draft.json`, exportTheme(themeOf(design)));
    say(
      isBadPalette || isBadGreeting
        ? t("branding.export.draftInvalid")
        : t("branding.export.draftDone"),
    );
  };

  let previewText = t("branding.preview.now");
  if (isBadPalette) {
    previewText = t("branding.preview.lastColours");
  } else if (isChanged) {
    previewText = draft.isImported ? t("branding.preview.imported") : t("branding.preview.changes");
  }
  const { theme } = branding;
  const noteTexts = {
    readOnly: t("editing.readOnlyHint"),
    cannot: cannotText(canReset ? ["publish"] : ["publish", "reset"]),
    checking: t("branding.cannot.checking"),
  };
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-[1_1_20rem] flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <PageTitle>{t("branding.title")}</PageTitle>
            {branding.state === "ready" &&
              (isOld ? (
                <Badge>{t("branding.stale.badge")}</Badge>
              ) : (
                <Badge tone="success">{t("branding.published")}</Badge>
              ))}
            {branding.state === "unavailable" && (
              <Badge tone="destructive">{t("branding.broken")}</Badge>
            )}
          </div>
          <p className="max-w-[70ch] text-muted-foreground">{t("branding.description")}</p>
        </div>
        <div className="flex flex-wrap gap-2 empty:hidden">
          {canEdit && (
            <Button variant="outline" onClick={() => setDialog("import")}>
              {t("branding.import.action")}
            </Button>
          )}
          {theme && (
            <Button variant="outline" onClick={() => exportPublished(theme)}>
              {isOld ? t("branding.stale.export") : t("branding.export.action")}
            </Button>
          )}
          {canReset && branding.state !== "unset" && (
            <Button
              variant="outline"
              className="text-destructive"
              focusableWhenDisabled
              disabled={isBlocked}
              onClick={onReset}
            >
              {t("branding.reset.button")}
            </Button>
          )}
        </div>
      </div>
      {model.mustLoad && <LoadNote model={model} reason={model.mustLoad} loading={loading} />}
      {failure && !model.mustLoad && <OldNote {...failure} />}
      {note === "noAccess" && <AccessNote error={accessError} onRetry={onRetry} />}
      <Outcome model={model} hasAlert />
      {branding.state === "unavailable" && (
        <Alert>
          <AlertTitle>{t("branding.brokenTitle")}</AlertTitle>
          <AlertDescription>{t("branding.brokenText")}</AlertDescription>
        </Alert>
      )}
      {note !== null && note !== "noAccess" && (
        <InfoNote>
          {[
            noteTexts[note],
            // It is too early for that while the page only checks it.
            ...(model.draft && note !== "checking" ? [t("branding.cannot.draft")] : []),
          ].join(" ")}
        </InfoNote>
      )}
      <PreviewCard presentation={{ ...site, look }} text={previewText}>
        {branding.state === "ready" && <Version revision={branding.revision} isOld={isOld} />}
        {branding.state === "unset" && (isOld ? t("branding.stale.none") : t("branding.card.none"))}
        {branding.state === "unavailable" && t("branding.card.broken")}
      </PreviewCard>
      <Tabs value={tab} onValueChange={(next: EditorTab) => setTab(next)}>
        <TabsList aria-label={t("branding.title")}>
          <TabsTrigger value="colours">{t("branding.colours.title")}</TabsTrigger>
          <TabsTrigger value="images">{t("branding.images.tab")}</TabsTrigger>
          <TabsTrigger value="layout">{t("branding.layout.title")}</TabsTrigger>
        </TabsList>
        <TabsContent value="colours">
          <ColoursCard
            palette={design.palette}
            rejected={rejected}
            onChange={canEdit ? (next) => change({ palette: next }) : null}
          />
        </TabsContent>
        <TabsContent value="images">
          <ImagesCard
            design={design}
            look={look}
            rejected={rejected}
            actions={
              canEdit
                ? {
                    onChoose: setDialog,
                    onRemove: (name) => {
                      const { [name]: _removed, ...images } = design.images;
                      change({ images });
                    },
                  }
                : null
            }
          />
        </TabsContent>
        <TabsContent value="layout">
          {canEdit ? (
            <LayoutCards design={design} look={look} rejected={rejected} onChange={change} />
          ) : (
            <LayoutFacts design={design} />
          )}
        </TabsContent>
      </Tabs>
      {model.draft && (
        <ChangesBar
          draft={draft}
          changes={isChanged ? changesOf(server.design, design) : null}
          problem={
            (isBadPalette && t("branding.changes.correctColours")) ||
            (isBadGreeting && t("branding.changes.correctGreeting")) ||
            (model.mustLoad && t("branding.mustLoad.first")) ||
            null
          }
          note={rejected && t("branding.rejected.note")}
          isBlocked={isBlocked}
          onDiscard={() => setDialog("discard")}
          // The user can't correct anything or publish it then, and this keeps it for later.
          onPublish={canEdit ? onPublish : null}
          onExport={canEdit ? null : exportDraft}
        />
      )}
      {dialog === "import" && (
        <ImportDialog
          onUse={(next) => {
            close();
            onEvent({ type: "replaced", design: next });
          }}
          onClose={close}
        />
      )}
      {dialog !== null && dialog !== "import" && dialog !== "discard" && (
        <ImageDialog
          name={dialog}
          design={design}
          look={look}
          onUse={(image) => {
            close();
            change({ images: { ...design.images, [dialog]: image } });
          }}
          onClose={close}
        />
      )}
      {dialog === "discard" && model.draft && (
        <DiscardDialog
          onClose={close}
          onConfirm={() => {
            close();
            onEvent({ type: "discarded" });
          }}
        />
      )}
    </>
  );
}

/** Why nothing can be published or reset before the user has loaded the branding, and the button for it. */
function LoadNote({
  model: { lost },
  reason,
  loading: { error, isPending, onLoad },
}: {
  model: Model;
  reason: NonNullable<Model["mustLoad"]>;
  loading: Loading;
}) {
  const { t } = useTranslation();
  const errorText = useErrorText();
  const problem = error && errorText(error);
  const isLost = reason === "lost";
  const earlier = isLost ? lost.length - 1 : lost.length;
  const text = isLost ? t("branding.lost.text") : t("branding.conflict.text");
  const others = [
    ...(earlier > 0 ? [t("branding.lost.earlier", { count: earlier })] : []),
    ...(problem ? [`${t("branding.stale.title")}. ${problem.description}`] : []),
  ];
  return (
    <Alert>
      <AlertTitle>{isLost ? t("branding.lost.title") : t("branding.conflict.title")}</AlertTitle>
      <AlertDescription>
        {others.length > 0 &&
          [text, ...others].map((paragraph) => <p key={paragraph}>{paragraph}</p>)}
        {/* It is about all of them. */}
        <WithOperationIds operationIds={[...lost, problem?.operationId ?? null]}>
          {others.length > 0 ? "" : text}
        </WithOperationIds>
        <Button
          variant="outline"
          className="mt-2.5"
          data-load
          focusableWhenDisabled
          disabled={isPending}
          onClick={onLoad}
        >
          {t("branding.mustLoad.action")}
        </Button>
      </AlertDescription>
    </Alert>
  );
}

/** Says that the page doesn't know what the user can do. They can still look at the branding. */
function AccessNote({ error, onRetry }: { error: Error | null; onRetry: () => void }) {
  const { t } = useTranslation();
  const errorText = useErrorText();
  // The server can also have answered without saying this.
  const problem = error && errorText(error);
  return (
    <Alert>
      <AlertDescription>
        <WithOperationId operationId={problem?.operationId ?? null}>
          {[t("branding.save.noAccess"), ...(problem ? [problem.description] : [])].join(" ")}
        </WithOperationId>
        <Button variant="outline" className="mt-2.5" onClick={onRetry}>
          {t("actions.retry")}
        </Button>
      </AlertDescription>
    </Alert>
  );
}

/** What became of earlier requests, if nothing else on the page says so. */
function Outcome({
  model: { lost, mustLoad, notice },
  hasAlert,
}: {
  model: Model;
  /** Whether `LoadNote` is there if the user has to load something. It also has the earlier requests. */
  hasAlert: boolean;
}) {
  const { t } = useTranslation();
  const isConflict = !hasAlert && mustLoad === "different";
  return (
    <>
      {!(hasAlert && mustLoad) && <LostNote lost={lost} />}
      {(notice === "refused" || isConflict) && <InfoNote>{t("branding.notice.refused")}</InfoNote>}
      {(notice === "published" || notice === "reset") && (
        <output className="flex flex-col gap-0.5 rounded-md bg-secondary px-3.5 py-2.5">
          <span className="font-semibold">
            {notice === "published"
              ? t("branding.notice.publishedTitle")
              : t("branding.notice.resetTitle")}
          </span>
          <span>{t("branding.notice.text")}</span>
        </output>
      )}
    </>
  );
}

function DiscardDialog(props: { onClose: () => void; onConfirm: () => void }) {
  const { t } = useTranslation();
  return (
    <ConfirmDialog
      title={t("branding.changes.discardTitle")}
      description={t("branding.changes.discardText")}
      action={t("branding.changes.discard")}
      cancel={t("actions.cancel")}
      {...props}
    />
  );
}

/** The draft. It stays visible while the user scrolls. */
function ChangesBar({
  draft,
  changes,
  problem,
  note,
  isBlocked,
  onDiscard,
  onPublish,
  onExport,
}: {
  draft: Draft;
  /** Null if the server has just this. */
  changes: Changes | null;
  /** What the user has to do first. */
  problem: string | null;
  /** What to know before publishing. */
  note: string | null;
  isBlocked: boolean;
  onDiscard: () => void;
  onPublish: (() => void) | null;
  onExport: (() => void) | null;
}) {
  const { t } = useTranslation();
  const pendingText = usePendingText();
  const bar = useRef<HTMLDivElement>(null);
  const shown = useRef<typeof draft>(null);
  useEffect(() => {
    const { activeElement } = document;
    if (shown.current !== draft && activeElement instanceof HTMLInputElement) {
      // This bar, or an error below the field, can have appeared since the user last typed.
      keepInView(activeElement, bar.current);
    }
    shown.current = draft;
  }, [draft]);
  return (
    <div
      ref={bar}
      data-bottom-bar
      // The browser also keeps what gets the focus above this.
      className="sticky bottom-4 flex flex-col gap-2.5 [html:has(&)]:scroll-pb-40"
    >
      {changes && onPublish && (problem ?? note) && (
        <LockedNote>{problem ?? note ?? ""}</LockedNote>
      )}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border bg-card px-5 py-3.5 shadow-floating">
        <output className="flex-[1_1_12.5rem]">
          <span className="block font-semibold">
            {changes ? t("branding.changes.title") : t("branding.changes.noneTitle")}
          </span>
          <span className="block text-muted-foreground first-letter:uppercase">
            {changes ? pendingText(changes) : t("branding.changes.noneText")}
          </span>
        </output>
        <div className="flex gap-3">
          <Button variant="outline" onClick={onDiscard}>
            {t("branding.changes.discard")}
          </Button>
          {onExport && (
            <Button variant="outline" onClick={onExport}>
              {t("branding.export.draft")}
            </Button>
          )}
          {changes && onPublish && (
            <Button
              focusableWhenDisabled
              disabled={problem !== null || isBlocked}
              onClick={onPublish}
            >
              {t("branding.changes.publish")}
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}

function download(name: string, text: string): void {
  const address = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = address;
  link.download = name;
  link.click();
  // The browser has begun to read it by then.
  setTimeout(() => URL.revokeObjectURL(address), 60_000);
}
