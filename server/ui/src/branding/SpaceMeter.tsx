import { cn } from "cn";
import { useTranslation } from "react-i18next";
import { TOTAL_SIZE, sizeOf } from "./picture";

/** How much of the space for pictures is used. `withFile` is for a file that is not added yet. */
export function SpaceMeter({
  used,
  withFile = false,
  error = null,
}: {
  used: number;
  withFile?: boolean;
  /** Why the server did not accept all pictures together. It gets the focus. */
  error?: string | null;
}) {
  const { t } = useTranslation();
  const size = sizeOf(used);
  const isOver = size > TOTAL_SIZE;
  const values = { used: size, most: TOTAL_SIZE, left: TOTAL_SIZE - size };
  let text = withFile ? t("branding.images.usedWith", values) : t("branding.images.used", values);
  if (isOver) {
    text = t("branding.images.overWith", values);
  }
  return (
    <div className="flex flex-col gap-1.5">
      <meter
        aria-label={t("branding.images.space")}
        min={0}
        max={TOTAL_SIZE}
        value={size}
        aria-valuetext={text}
        className="sr-only"
      />
      <div
        aria-hidden
        className="h-2 overflow-hidden rounded-sm bg-secondary inset-ring inset-ring-input"
      >
        <div
          className={cn("h-full", isOver ? "bg-destructive" : "bg-primary")}
          style={{ width: `${Math.min(1, size / TOTAL_SIZE) * 100}%` }}
        />
      </div>
      <p className="text-sm text-muted-foreground">{text}</p>
      {error && (
        <p role="alert" tabIndex={-1} data-rejected className="text-destructive">
          {error}
        </p>
      )}
    </div>
  );
}
