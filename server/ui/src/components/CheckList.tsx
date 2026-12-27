import { useId } from "react";

/** Choices of which the user can make several. */
export function CheckList<Value extends string>({
  legend,
  options,
  checked,
  onChange,
  hint,
  error,
  disabled,
}: {
  legend: string;
  /** The value is shown too, as other software uses it. */
  options: { value: Value; label: string }[];
  checked: Value[];
  onChange: (checked: Value[]) => void;
  hint?: string | undefined;
  error?: string | null | undefined;
  disabled: boolean;
}) {
  const errorId = useId();
  return (
    <fieldset disabled={disabled} className="flex flex-col">
      <legend className="pb-1 font-medium">{legend}</legend>
      {options.map(({ value, label }, index) => (
        <label key={value} className="flex min-h-9 items-center gap-2.5 max-md:min-h-11">
          <input
            type="checkbox"
            className="size-4.5 shrink-0 accent-primary"
            aria-invalid={(index === 0 && Boolean(error)) || undefined}
            aria-describedby={error ? errorId : undefined}
            checked={checked.includes(value)}
            onChange={({ target }) =>
              onChange(
                target.checked ? [...checked, value] : checked.filter((other) => other !== value),
              )
            }
          />
          {label} <span className="ml-auto font-mono text-sm text-muted-foreground">{value}</span>
        </label>
      ))}
      {hint && <p className="text-sm text-muted-foreground">{hint}</p>}
      {error && (
        <p id={errorId} role="alert" className="text-destructive">
          {error}
        </p>
      )}
    </fieldset>
  );
}
