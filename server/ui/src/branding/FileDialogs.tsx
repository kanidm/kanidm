import { cn } from "cn";
import { useEffect, useId, useRef, useState, type ReactNode, type SubmitEvent } from "react";
import { useTranslation } from "react-i18next";
import type { ImageName } from "@/api/branding";
import { PageDialog } from "@/components/PageDialog";
import { Button } from "@/components/ui/button";
import { DialogActions } from "@/components/ui/dialog";
import { SpaceMeter } from "./SpaceMeter";
import { Thumbnail } from "./Thumbnail";
import { readDesignFile, readImageFile } from "./chosenFile";
import type { Look } from "./look";
import { RULES, TOTAL_SIZE, sizeOf } from "./picture";
import {
  useAboutImage,
  useFileProblem,
  useImageTexts,
  usePictureProblem,
  useSummary,
} from "./texts";
import {
  differences,
  fitsTogether,
  sourceOf,
  usedBy,
  type Design,
  type DesignImage,
} from "./theme";

/** What is in the file that the user chose. */
interface Chosen<Content> {
  name: string;
  /** Null while it is read, and if there is an error. */
  content: Content | null;
  error: string | null;
}

/** Reads the last file that the user chose. `read` returns either its content or what is wrong. */
function useChosenFile<Content>(
  read: (file: File) => Promise<{ content: Content } | { error: string }>,
) {
  const { t } = useTranslation();
  const [chosen, setChosen] = useState<Chosen<Content> | null>(null);
  const last = useRef<File | null>(null);
  useEffect(
    () => () => {
      last.current = null;
    },
    [],
  );
  const choose = async (file: File) => {
    last.current = file;
    const nothing = { name: file.name, content: null, error: null };
    setChosen(nothing);
    const result = await read(file).catch(() => ({ error: t("branding.file.unreadable") }));
    if (last.current === file) {
      setChosen({ ...nothing, ...result });
    }
  };
  return { chosen, choose };
}

interface FileFormProps<Content> {
  title: string;
  description: string;
  /** The types of files that the browser offers. */
  accept: string;
  chosen: Chosen<Content> | null;
  onChoose: (file: File) => Promise<void>;
  /** Shown in place of any other content of the file. */
  error?: string | null;
  /** What the file has. */
  about: string | null;
  thumbnail?: ReactNode;
  onUse: (content: Content) => void;
  onClose: () => void;
  children?: ReactNode;
}

/** Asks for a file, and shows what is in it before it is used. */
function FileDialog<Content>({
  title,
  description,
  accept,
  chosen,
  onChoose,
  error: otherError = null,
  about,
  thumbnail,
  onUse,
  onClose,
  children,
}: FileFormProps<Content>) {
  const { t } = useTranslation();
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const [isMissing, setIsMissing] = useState(false);
  const missing = isMissing && !chosen ? t("branding.file.missing") : null;
  const error = chosen?.error ?? otherError ?? missing;
  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (chosen?.content && !error) {
      onUse(chosen.content);
      return;
    }
    setIsMissing(true);
    button.current?.focus();
  };
  return (
    <PageDialog title={title} description={description} onClose={onClose}>
      <form noValidate onSubmit={submit} className="flex flex-col gap-4">
        <div className="flex flex-col gap-2">
          <p id={`${id}-label`} className="font-medium">
            {t("branding.file.label")}
          </p>
          <div
            className={cn(
              "flex flex-wrap items-center gap-3 rounded-md border border-input p-3",
              error && "border-destructive",
            )}
          >
            {thumbnail}
            <output className="min-w-0 flex-[1_1_9.375rem]">
              <span className="block wrap-anywhere">
                {chosen ? chosen.name : t("branding.file.none")}
              </span>
              {about && (
                <span className="block text-sm text-muted-foreground first-letter:uppercase">
                  {about}
                </span>
              )}
            </output>
            <input
              ref={input}
              type="file"
              hidden
              accept={accept}
              onChange={({ target }) => {
                const file = target.files?.[0];
                // The user can choose the same file again after they have changed it.
                target.value = "";
                if (file) {
                  void onChoose(file);
                }
              }}
            />
            <Button
              ref={button}
              variant="outline"
              data-main-action
              aria-describedby={error ? `${id}-label ${id}-error` : `${id}-label`}
              onClick={() => input.current?.click()}
            >
              {chosen ? t("branding.file.chooseOther") : t("branding.file.choose")}
            </Button>
          </div>
          {error && (
            <p id={`${id}-error`} role="alert" className="text-destructive">
              {error}
            </p>
          )}
        </div>
        {children}
        <DialogActions>
          <Button variant="outline" onClick={onClose}>
            {t("actions.cancel")}
          </Button>
          <Button type="submit">{t("branding.file.use")}</Button>
        </DialogActions>
      </form>
    </PageDialog>
  );
}

/** Choose one of the pictures of a theme. */
export function ImageDialog({
  name,
  design,
  look,
  onUse,
  onClose,
}: {
  name: ImageName;
  design: Design;
  look: Look;
  onUse: (image: DesignImage) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [designBefore] = useState(design);
  const text = useImageTexts()[name];
  const aboutImage = useAboutImage();
  const problemText = usePictureProblem();
  const { chosen, choose } = useChosenFile<DesignImage>(async (file) => {
    const { image, problem } = await readImageFile(name, file);
    return image ? { content: image } : { error: problemText(name, problem) };
  });
  const image = chosen?.content ?? null;
  const others = usedBy(design, name);
  const used = others + (image?.size ?? 0);
  const left = Math.floor((TOTAL_SIZE * 1024 - others) / 1024);
  const sizes = { used: sizeOf(used), most: TOTAL_SIZE, left };
  let tooMuch: string | null = null;
  if (!fitsTogether(used)) {
    tooMuch = left > 0 ? t("branding.file.total", sizes) : t("branding.file.full", sizes);
  }
  const title = design.images[name]
    ? t("branding.images.change", { image: text.the })
    : t("branding.images.add", { image: text.the });
  return (
    <FileDialog
      title={title}
      description={`${text.where} ${text.rule}.`}
      accept={RULES[name].types.join()}
      chosen={chosen}
      onChoose={choose}
      error={tooMuch}
      about={image && aboutImage(image)}
      thumbnail={
        image && (
          <Thumbnail
            name={name}
            source={sourceOf(image)}
            palette={look.palette}
            surface={look.surface}
            alt={t("branding.file.picture")}
            className="h-21 w-28"
          />
        )
      }
      onUse={onUse}
      onClose={onClose}
    >
      {/* Screen readers only announce changes, so this is always there. */}
      <output className="rounded-md bg-secondary px-3.5 py-2.5 empty:sr-only">
        {differences(designBefore, design).length > 0 && t("branding.file.other")}
      </output>
      {image && <SpaceMeter used={used} withFile />}
    </FileDialog>
  );
}

/** Choose branding that was exported before, here or on another server. */
export function ImportDialog({
  onUse,
  onClose,
}: {
  onUse: (design: Design) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const summary = useSummary();
  const problemText = useFileProblem();
  const { chosen, choose } = useChosenFile<Design>(async (file) => {
    const { design, problem } = await readDesignFile(file);
    return design ? { content: design } : { error: problemText(problem) };
  });
  return (
    <FileDialog
      title={t("branding.import.title")}
      description={t("branding.import.text")}
      accept="application/json,.json"
      chosen={chosen}
      onChoose={choose}
      about={chosen?.content ? summary(chosen.content) : null}
      onUse={onUse}
      onClose={onClose}
    />
  );
}
