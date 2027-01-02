import { useId, useRef } from "react";
import { flushSync } from "react-dom";
import { useTranslation } from "react-i18next";
import { CardHeader, code, rowStyle } from "@/administration/RowsCard";
import { Card } from "@/components/Card";
import { FieldTexts, inputStyle } from "@/components/Field";
import { Button } from "@/components/ui/button";
import { cn } from "cn";
import { MINIMUM_CONTRAST, contrast, isColour, isDark, type Palette } from "./colours";
import type { Rejected } from "./rejected";

/** The colours of Kanidm, to begin with. */
const FIRST_PALETTE: Palette = { panel: "#2A3455", lettering: "#FFFFFF", accent: "#FFFFFF" };

/** Never more than it is. */
const ratioText = (ratio: number) => (Math.floor(ratio * 10) / 10).toFixed(1);

type ColourName = keyof Palette;
const COLOURS: ColourName[] = ["panel", "lettering", "accent"];

/** The colour that the server did not accept. */
function colourOf(rejected: Rejected | null): ColourName | null {
  const field = rejected?.field;
  // The other two have to fit this one.
  return field === "palette"
    ? "panel"
    : (COLOURS.find((name) => field === `palette.${name}`) ?? null);
}

function useColourTexts() {
  const { t } = useTranslation();
  const problemOf = (palette: Palette, name: ColourName): string | null => {
    if (!isColour(palette[name])) {
      return t("branding.colours.invalid");
    }
    if (name === "panel" || !isColour(palette.panel)) {
      return null;
    }
    const value = contrast(palette[name], palette.panel);
    if (value >= MINIMUM_CONTRAST) {
      return null;
    }
    const ratio = ratioText(value);
    if (name === "lettering") {
      return isDark(palette.panel)
        ? t("branding.colours.lighterText", { ratio })
        : t("branding.colours.darkerText", { ratio });
    }
    return isDark(palette.panel)
      ? t("branding.colours.lighterHighlight", { ratio })
      : t("branding.colours.darkerHighlight", { ratio });
  };
  return {
    problemOf,
    names: {
      panel: {
        label: t("branding.colours.panel"),
        hint: t("branding.colours.panelText"),
        pick: t("branding.colours.pickPanel"),
      },
      lettering: {
        label: t("branding.colours.lettering"),
        hint: t("branding.colours.letteringText"),
        pick: t("branding.colours.pickLettering"),
      },
      accent: {
        label: t("branding.colours.accent"),
        hint: t("branding.colours.accentText"),
        pick: t("branding.colours.pickAccent"),
      },
    },
  };
}

/** The colours of a theme. Without `onChange`, they can only be seen. */
export function ColoursCard({
  palette,
  rejected = null,
  onChange,
}: {
  palette: Palette | null;
  rejected?: Rejected | null;
  onChange: ((palette: Palette | null) => void) | null;
}) {
  const { t } = useTranslation();
  const { names } = useColourTexts();
  const card = useRef<HTMLDivElement>(null);
  // The button that the user pressed goes, so the focus has to move.
  const change = (next: Palette | null) => {
    flushSync(() => onChange?.(next));
    card.current?.querySelector<HTMLElement>(next ? "input" : "h2")?.focus();
  };
  return (
    <Card ref={card} className="overflow-hidden p-0">
      <CardHeader title={t("branding.colours.title")} description={t("branding.colours.text")}>
        {onChange &&
          (palette ? (
            <Button
              variant="remove"
              aria-label={t("branding.colours.remove")}
              onClick={() => change(null)}
            >
              {t("actions.remove")}
            </Button>
          ) : (
            <Button variant="outline" onClick={() => change(FIRST_PALETTE)}>
              {t("branding.colours.choose")}
            </Button>
          ))}
      </CardHeader>
      {!palette && <p className="border-t px-5 py-3 max-md:px-4">{t("branding.colours.none")}</p>}
      {palette && onChange && (
        <div className="grid items-start gap-5 border-t p-5 md:grid-cols-3">
          {COLOURS.map((name) => (
            <ColourField
              key={name}
              name={name}
              palette={palette}
              rejected={colourOf(rejected) === name ? (rejected?.text ?? null) : null}
              onChange={(value) => onChange({ ...palette, [name]: value.toUpperCase() })}
            />
          ))}
        </div>
      )}
      {palette && !onChange && (
        <ul>
          {COLOURS.map((name) => (
            <li key={name} className={rowStyle}>
              <span
                aria-hidden
                className="size-8 shrink-0 rounded-md border border-input"
                style={{ backgroundColor: palette[name] }}
              />
              <div className="min-w-0 flex-1">
                <p>{names[name].label}</p>
                <p className="text-sm text-muted-foreground">{names[name].hint}</p>
              </div>
              <span className={code}>{palette[name]}</span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function ColourField({
  name,
  palette,
  rejected,
  onChange,
}: {
  name: ColourName;
  palette: Palette;
  /** Why the server did not accept this colour. */
  rejected: string | null;
  onChange: (value: string) => void;
}) {
  const { t } = useTranslation();
  const ratioId = useId();
  const { names, problemOf } = useColourTexts();
  const { label, hint, pick } = names[name];
  const value = palette[name];
  const error = problemOf(palette, name) ?? rejected;
  const hasRatio = name !== "panel" && !error && isColour(palette.panel);
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <FieldTexts
        label={label}
        hint={hint}
        error={error}
        describedBy={hasRatio ? ratioId : undefined}
      >
        {(control) => (
          <div className="flex gap-2">
            <input
              type="color"
              aria-label={pick}
              value={isColour(value) ? value.toLowerCase() : "#000000"}
              onChange={(event) => onChange(event.target.value)}
              className="size-10.5 shrink-0 cursor-pointer rounded-md border border-input bg-card p-0.75 max-md:size-11"
            />
            <input
              {...control}
              data-rejected={rejected ? true : undefined}
              value={value}
              onChange={(event) => onChange(event.target.value)}
              maxLength={7}
              autoComplete="off"
              spellCheck={false}
              className={cn(inputStyle, "min-w-0 font-mono text-sm")}
            />
          </div>
        )}
      </FieldTexts>
      {hasRatio && (
        <p id={ratioId} className="text-sm">
          {t("branding.colours.contrast", {
            ratio: ratioText(contrast(value, palette.panel)),
          })}
        </p>
      )}
    </div>
  );
}
