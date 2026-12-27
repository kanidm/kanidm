import type { ReactNode } from "react";

/** Says that something is not of use to anybody yet, with a button to change that. */
export function NobodyNote({
  title,
  children,
  button,
}: {
  title: string;
  children: string;
  button: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center gap-3 rounded-xl border border-editing-border bg-editing-soft px-5 py-3.5">
      <p className="flex-[1_1_16.25rem]">
        <strong className="font-semibold">{title}</strong> {children}
      </p>
      {button}
    </div>
  );
}
