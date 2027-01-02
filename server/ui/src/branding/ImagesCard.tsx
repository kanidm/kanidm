import { useId, useRef } from "react";
import { useTranslation } from "react-i18next";
import type { ImageName } from "@/api/branding";
import { code, rowStyle } from "@/administration/RowsCard";
import { Card } from "@/components/Card";
import { Button } from "@/components/ui/button";
import { IsolatedText } from "./IsolatedText";
import { SpaceMeter } from "./SpaceMeter";
import { Thumbnail } from "./Thumbnail";
import type { Look } from "./look";
import type { Rejected } from "./rejected";
import { useSite } from "./site";
import { useAboutImage, useImageTexts } from "./texts";
import { usedBy, type Design } from "./theme";

const LOGOS: ImageName[] = ["logo", "sidebar_mark", "icon"];
const PICTURES: ImageName[] = ["sign_in", "sign_in_compact", "help", "signed_out"];
/** Changes the name of the site. */
const COMMAND = "kanidm system domain set-displayname";

interface Props {
  design: Design;
  look: Look;
  /** Without these, the pictures can only be seen. */
  actions: { onChoose: (name: ImageName) => void; onRemove: (name: ImageName) => void } | null;
  rejected: Rejected | null;
}

/** The name of the site, and all pictures of a theme. */
export function ImagesCard({ design, rejected, ...props }: Props) {
  const { t } = useTranslation();
  const site = useSite().isolatedName;
  const listOf = (title: string, names: ImageName[]) => (
    <>
      <h3 className="border-t px-5 pt-4 pb-2 font-semibold max-md:px-4">{title}</h3>
      <ul aria-label={title}>
        {names.map((name) => (
          <ImageRow
            key={name}
            name={name}
            design={design}
            error={rejected?.field === name ? rejected.text : null}
            {...props}
          />
        ))}
      </ul>
    </>
  );
  return (
    <Card className="overflow-hidden p-0">
      <div className="flex flex-col gap-3.5 p-5">
        <div>
          <h2 className="text-lg font-semibold">{t("branding.images.title")}</h2>
          <p className="max-w-[70ch] text-muted-foreground">{t("branding.images.text")}</p>
        </div>
        <SpaceMeter
          used={usedBy(design)}
          error={rejected?.field === "theme" ? rejected.text : null}
        />
      </div>
      <div className="border-t px-5 py-3 max-md:px-4">
        <p className="font-medium wrap-anywhere">
          <IsolatedText>{t("branding.images.siteName", { name: site })}</IsolatedText>
        </p>
        <p className="text-muted-foreground">
          {t("branding.images.siteNameText")}{" "}
          <span className={`inline-block ${code}`}>{COMMAND}</span>
        </p>
      </div>
      {listOf(t("branding.images.logos"), LOGOS)}
      {listOf(t("branding.images.pictures"), PICTURES)}
    </Card>
  );
}

function ImageRow({
  name,
  design,
  look,
  actions,
  error,
}: Omit<Props, "rejected"> & { name: ImageName; error: string | null }) {
  const { t } = useTranslation();
  const about = useAboutImage();
  const text = useImageTexts()[name];
  const change = useRef<HTMLButtonElement>(null);
  const errorId = useId();
  const image = design.images[name];
  const source = look.images[name];
  return (
    <li className={rowStyle}>
      <Thumbnail name={name} source={source} palette={look.palette} surface={look.surface} />
      <div className="min-w-0 flex-[1_1_13.75rem]">
        <p className="font-medium">{text.name}</p>
        <p className="text-muted-foreground">{text.where}</p>
        <p className="text-sm text-muted-foreground">
          {image ? about(image) : `${text.rule}. ${text.none}`}
        </p>
        {error && (
          <p id={errorId} role="alert" className="text-destructive">
            {error}
          </p>
        )}
      </div>
      {name === "icon" && source && (
        <div className="flex items-center gap-2.5">
          <img src={source} alt={t("branding.images.icon32")} className="size-8" />
          <img src={source} alt={t("branding.images.icon16")} className="size-4" />
        </div>
      )}
      {actions && (
        <div className="flex gap-2">
          <Button
            ref={change}
            variant="outline"
            aria-describedby={error ? errorId : undefined}
            data-rejected={error ? true : undefined}
            aria-label={
              image
                ? t("branding.images.change", { image: text.the })
                : t("branding.images.add", { image: text.the })
            }
            onClick={() => actions.onChoose(name)}
          >
            {image ? t("actions.change") : t("actions.add")}
          </Button>
          {image && (
            <Button
              variant="remove"
              aria-label={t("branding.images.remove", { image: text.the })}
              onClick={() => {
                // This button goes with the picture.
                change.current?.focus();
                actions.onRemove(name);
              }}
            >
              {t("actions.remove")}
            </Button>
          )}
        </div>
      )}
    </li>
  );
}
