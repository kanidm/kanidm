import { cn } from "cn";
import { useId, type ComponentProps, type ReactNode } from "react";

interface Texts {
  label: string;
  hint?: string;
  error?: string | null | undefined;
}

interface ControlProps {
  id: string;
  "aria-invalid": true | undefined;
  "aria-describedby": string | undefined;
}

export const inputStyle =
  "min-h-10.5 w-full rounded-md border border-input bg-card px-3 placeholder:text-muted-foreground aria-invalid:border-destructive max-md:min-h-11";

/** A text field with its label, hint and error. */
export function Field({
  label,
  hint,
  error,
  className,
  "aria-describedby": describedBy,
  ...props
}: Texts & ComponentProps<"input">) {
  return (
    <FieldTexts label={label} {...(hint && { hint })} error={error} describedBy={describedBy}>
      {(control) => <input {...control} className={cn(inputStyle, className)} {...props} />}
    </FieldTexts>
  );
}

/** The same as `Field`, for text that is longer than a line. */
export function TextAreaField({
  label,
  hint,
  error,
  className,
  "aria-describedby": describedBy,
  ...props
}: Texts & ComponentProps<"textarea">) {
  return (
    <FieldTexts label={label} {...(hint && { hint })} error={error} describedBy={describedBy}>
      {(control) => (
        <textarea {...control} className={cn(inputStyle, "py-2.5", className)} {...props} />
      )}
    </FieldTexts>
  );
}

/** The same as `Field`, for a choice between a few values. */
export function SelectField({
  label,
  hint,
  error,
  options,
  ...props
}: Texts & {
  options: { value: string; label: string }[];
} & ComponentProps<"select">) {
  return (
    <FieldTexts label={label} {...(hint && { hint })} error={error} describedBy={undefined}>
      {(control) => (
        <select {...control} className={inputStyle} {...props}>
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      )}
    </FieldTexts>
  );
}

/** Something that the user has to confirm. */
export function CheckField({
  label,
  error,
  ...props
}: Omit<Texts, "hint"> & Omit<ComponentProps<"input">, "type">) {
  const errorId = `${useId()}-error`;
  return (
    <div className="flex flex-col gap-1.5">
      <label className="flex min-h-9 items-start gap-2.5 py-1.5 max-md:min-h-11">
        <input
          type="checkbox"
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? errorId : undefined}
          className="mt-0.5 size-4.5 shrink-0 accent-primary"
          {...props}
        />
        {label}
      </label>
      {error && (
        <p id={errorId} role="alert" className="text-destructive">
          {error}
        </p>
      )}
    </div>
  );
}

/** The label, hint and error of any control. */
export function FieldTexts({
  label,
  hint,
  error,
  describedBy,
  isLabelHidden = false,
  children,
}: Texts & {
  describedBy: string | undefined;
  /** Whether only screen readers have the label. */
  isLabelHidden?: boolean;
  children: (props: ControlProps) => ReactNode;
}) {
  const id = useId();
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;
  const descriptions = [error ? errorId : describedBy, hint && hintId].filter(Boolean).join(" ");
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className={isLabelHidden ? "sr-only" : "font-medium"}>
        {label}
      </label>
      {children({
        id,
        "aria-invalid": error ? true : undefined,
        "aria-describedby": descriptions || undefined,
      })}
      {hint && (
        <p id={hintId} className="text-sm text-muted-foreground">
          {hint}
        </p>
      )}
      {error && (
        <p id={errorId} role="alert" className="text-destructive">
          {error}
        </p>
      )}
    </div>
  );
}
