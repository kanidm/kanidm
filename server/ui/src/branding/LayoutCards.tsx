import { cn } from "cn";
import { useId, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Card } from "@/components/Card";
import { CheckField, Field } from "@/components/Field";
import { Detail } from "@/entry/DetailsCard";
import { paletteProperties } from "./document";
import { GREETING_LENGTH, greetingProblem } from "./greeting";
import type { Look } from "./look";
import type { Rejected } from "./rejected";
import type { Design } from "./theme";

interface Props {
  design: Design;
  look: Look;
  rejected: Rejected | null;
  onChange: (change: Partial<Design>) => void;
}

/** How the sign-in page is arranged, and what greets people after it. */
export function LayoutCards({ design, look, rejected, onChange }: Props) {
  const { t } = useTranslation();
  const errorOf = (field: Rejected["field"]) => (rejected?.field === field ? rejected.text : null);
  return (
    <>
      <Card className="flex flex-col gap-5">
        <div>
          <h2 className="text-lg font-semibold">{t("branding.layout.signIn")}</h2>
          <p className="max-w-[70ch] text-muted-foreground">{t("branding.layout.signInText")}</p>
        </div>
        <Options
          label={t("branding.layout.title")}
          value={look.layout}
          error={errorOf("layout")}
          options={[
            {
              value: "centred",
              label: t("branding.layout.centred"),
              text: t("branding.layout.centredText"),
              sketch: <LayoutSketch layout="centred" look={look} />,
            },
            {
              value: "split",
              label: t("branding.layout.split"),
              text: t("branding.layout.splitText"),
              sketch: <LayoutSketch layout="split" look={look} />,
            },
          ]}
          onChange={(layout) => onChange({ layout })}
        >
          {design.layout === "split" && !design.images.sign_in && (
            <p className="mt-2 text-muted-foreground">{t("branding.layout.noPicture")}</p>
          )}
        </Options>
        <Options
          label={t("branding.layout.surface")}
          value={look.surface}
          error={errorOf("surface")}
          options={[
            {
              value: "plain",
              label: t("branding.layout.plain"),
              text: t("branding.layout.plainText"),
              sketch: (
                <span aria-hidden className={cn(sketch, "border border-input bg-art-plain p-1.25")}>
                  <span className="block h-full border border-art-plain-line" />
                </span>
              ),
            },
            {
              value: "paper",
              label: t("branding.layout.paper"),
              text: t("branding.layout.paperText"),
              sketch: (
                <span
                  aria-hidden
                  className={cn(
                    sketch,
                    "border border-art-paper-line bg-[repeating-radial-gradient(circle,var(--art-paper)_0_3px,color-mix(in_srgb,var(--art-paper-line)_45%,var(--art-paper))_3px_4px)] p-1.25",
                  )}
                >
                  <span className="block h-full border border-art-paper-line bg-art-paper" />
                </span>
              ),
            },
          ]}
          onChange={(surface) => onChange({ surface })}
        />
      </Card>
      <Card className="flex flex-col gap-4">
        <div>
          <h2 className="text-lg font-semibold">{t("branding.layout.welcome")}</h2>
          <p className="max-w-[70ch] text-muted-foreground">{t("branding.layout.welcomeText")}</p>
        </div>
        <CheckField
          label={t("branding.layout.showWelcome")}
          checked={design.isWelcoming}
          error={errorOf("welcome")}
          data-rejected={errorOf("welcome") ? true : undefined}
          onChange={(event) => onChange({ isWelcoming: event.target.checked })}
        />
        {design.isWelcoming && (
          <Greeting
            value={design.greeting}
            rejected={errorOf("welcome.heading")}
            onChange={(greeting) => onChange({ greeting })}
          />
        )}
      </Card>
    </>
  );
}

/** Why the greeting can't be published. */
function useGreetingError(): (text: string) => string | null {
  const { t } = useTranslation();
  return (text) => {
    const length = Array.from(text).length;
    switch (greetingProblem(text)) {
      case "tooLong":
        return t("branding.layout.greetingTooLong", { most: GREETING_LENGTH, length });
      case "characters":
        return /^[ .,!?'’&():-]+$/.test(text)
          ? t("branding.layout.greetingNoLetter")
          : t("branding.layout.greetingCharacters");
      case "missing":
      case null:
        return null;
    }
  };
}

function Greeting({
  value,
  rejected,
  onChange,
}: {
  value: string;
  /** Why the server did not accept it. It decides what a letter is. */
  rejected: string | null;
  onChange: (value: string) => void;
}) {
  const { t } = useTranslation();
  const errorOf = useGreetingError();
  const text = value.trim();
  const values = { most: GREETING_LENGTH, length: Array.from(text).length };
  return (
    <div className="max-w-form">
      <Field
        label={t("branding.layout.greeting")}
        hint={
          text
            ? t("branding.layout.greetingLength", values)
            : t("branding.layout.greetingEmpty", values)
        }
        error={errorOf(text) ?? rejected}
        data-rejected={rejected ? true : undefined}
        autoComplete="off"
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </div>
  );
}

interface Option<Value> {
  value: Value;
  label: string;
  text: string;
  sketch: ReactNode;
}

function Options<Value extends string>({
  label,
  value,
  options,
  error,
  onChange,
  children,
}: {
  label: string;
  value: Value;
  options: Option<Value>[];
  /** Why the server did not accept what is chosen. */
  error: string | null;
  onChange: (value: Value) => void;
  children?: ReactNode;
}) {
  const name = useId();
  return (
    <fieldset className="min-w-0">
      <legend className="mb-2 font-medium">{label}</legend>
      <div className="grid gap-3 md:grid-cols-2">
        {options.map((option) => (
          <label
            key={option.value}
            className="flex cursor-pointer items-start gap-3 rounded-lg border px-4 py-3.5 has-checked:border-primary has-checked:inset-ring has-checked:inset-ring-primary"
          >
            <input
              type="radio"
              name={name}
              checked={option.value === value}
              aria-describedby={error ? `${name}-error` : undefined}
              data-rejected={error && option.value === value ? true : undefined}
              onChange={() => onChange(option.value)}
              className="mt-0.75 size-4.5 shrink-0 accent-primary"
            />
            <span className="flex min-w-0 flex-1 flex-col gap-0.5">
              <span className="font-medium">{option.label}</span>
              <span className="text-muted-foreground">{option.text}</span>
            </span>
            {option.sketch}
          </label>
        ))}
      </div>
      {error && (
        <p id={`${name}-error`} role="alert" className="mt-2 text-destructive">
          {error}
        </p>
      )}
      {children}
    </fieldset>
  );
}

const sketch = "h-13.5 w-21 shrink-0 rounded-sm";

function LayoutSketch({ layout, look: { palette } }: { layout: Look["layout"]; look: Look }) {
  return (
    <svg
      viewBox="0 0 84 54"
      aria-hidden
      className={cn(sketch, palette && "branded")}
      style={palette ? paletteProperties(palette) : undefined}
    >
      <rect x=".5" y=".5" width="83" height="53" rx="5" className="fill-hero stroke-input" />
      {layout === "centred" ? (
        <>
          <path
            d="M37 7h10v8H37z"
            className={palette ? "fill-sidebar-item-current" : "fill-logo"}
          />
          <path d="M26 19h32v27H26z" className="fill-logo" />
          <path d="M31 26h22M31 33h22M31 40h22" className="stroke-logo-foreground stroke-2" />
        </>
      ) : (
        <>
          <path d="M1 5a4 4 0 0 1 4-4h40v52H5a4 4 0 0 1-4-4z" className="fill-logo" />
          <path d="M23 13l12 7v14l-12 7-12-7V20z" className="fill-hero" />
          <path d="M50 14h28v26H50z" className="fill-logo" />
          <path d="M54 21h20M54 27h20M54 33h20" className="stroke-logo-foreground stroke-2" />
        </>
      )}
    </svg>
  );
}

/** The same for somebody who can't change it. */
export function LayoutFacts({ design }: { design: Design }) {
  const { t } = useTranslation();
  return (
    <Card className="flex flex-col gap-2">
      <h2 className="text-lg font-semibold">{t("branding.layout.title")}</h2>
      <dl>
        <Detail name={t("branding.layout.signIn")}>
          {design.layout === "split" ? t("branding.layout.split") : t("branding.layout.centred")}
        </Detail>
        <Detail name={t("branding.layout.surface")}>
          {design.surface === "paper" ? t("branding.layout.paper") : t("branding.layout.plain")}
        </Detail>
        <Detail name={t("branding.layout.welcome")}>
          {design.isWelcoming ? t("branding.layout.shown") : t("branding.layout.notShown")}
        </Detail>
      </dl>
    </Card>
  );
}
