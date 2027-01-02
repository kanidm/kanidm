/** A few choices beside each other, of which one is always chosen. */
export function Segments<Value extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: Value;
  options: { value: Value; label: string }[];
  onChange: (value: Value) => void;
}) {
  return (
    <fieldset
      aria-label={label}
      // The borders of the first row and column are outside, whichever those are.
      className="inline-flex min-w-0 flex-wrap overflow-clip rounded-md border"
    >
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={option.value === value}
          onClick={() => onChange(option.value)}
          className="-mt-px -ml-px min-h-10 grow cursor-pointer max-md:min-h-11 border-t border-l bg-card px-3.5 font-medium text-muted-foreground -outline-offset-3 hover:bg-muted aria-pressed:bg-secondary aria-pressed:font-semibold aria-pressed:text-foreground"
        >
          {option.label}
        </button>
      ))}
    </fieldset>
  );
}
