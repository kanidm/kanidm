import { cn } from "cn";
import { PlusIcon } from "lucide-react";
import { useRef, useState, type ComponentProps, type ReactNode, type Ref } from "react";
import { flushSync } from "react-dom";
import { useTranslation } from "react-i18next";
import { Badge } from "@/components/Badge";
import { Card } from "@/components/Card";
import { Button } from "@/components/ui/button";

export function CardHeader({
  title,
  description,
  badge,
  children,
}: {
  title: string;
  description: string;
  badge?: ComponentProps<typeof Badge> | undefined;
  children?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 p-5">
      <div className="flex-[1_1_17.5rem]">
        <h2
          tabIndex={-1}
          className="flex flex-wrap items-center gap-x-2 text-lg font-semibold outline-none"
        >
          {title} {badge && <Badge {...badge} />}
        </h2>
        <p className="max-w-[70ch] text-muted-foreground">{description}</p>
      </div>
      {children}
    </div>
  );
}

export function AddButton({ children, onClick }: { children: string; onClick: () => void }) {
  return (
    <Button variant="outline" onClick={onClick}>
      <PlusIcon className="size-4.5" strokeWidth={1.8} aria-hidden />
      {children}
    </Button>
  );
}

/** How many are shown at first, and added at a time. */
export const STEP = 20;

/** Shows the first few of many rows. */
export function useMore(step = STEP) {
  const list = useRef<HTMLUListElement>(null);
  const [limit, setLimit] = useState(step);
  return {
    list,
    limit,
    reset: () => setLimit(step),
    showMore: () => {
      flushSync(() => setLimit(limit + step));
      // The button moves down, or is gone.
      const next = list.current?.children[limit];
      if (next instanceof HTMLElement) {
        next.focus();
      }
    },
  };
}

/** Shown below the rows for as long as there are more. */
export function MoreRows({
  ref,
  total,
  limit,
  showMore,
  isNested = false,
}: {
  ref?: Ref<HTMLDivElement>;
  total: number;
  /** Whether they belong to one row of a card. */
  isNested?: boolean;
} & MoreState) {
  const { t } = useTranslation();
  return (
    total > limit && (
      <div
        ref={ref}
        className={cn(
          "flex items-center justify-between gap-3 border-t px-5 py-3 max-md:px-4",
          isNested && nestedStyle,
        )}
      >
        <p className="text-muted-foreground">{t("entries.shown", { shown: limit, total })}</p>
        <Button variant={isNested ? "ghost" : "outline"} onClick={showMore}>
          {t("entries.showMore")}
        </Button>
      </div>
    )
  );
}

type MoreState = Pick<ReturnType<typeof useMore>, "limit" | "showMore">;

/** A list of a few things that belong to an entry. */
export function RowsCard({
  title,
  description,
  badge,
  button,
  none,
  list,
  more,
  children,
}: {
  title: string;
  description: string;
  badge?: ComponentProps<typeof Badge> | undefined;
  button: ReactNode;
  /** Shown in place of the rows if there are none. */
  none: string | false;
  list?: Ref<HTMLUListElement>;
  /** Shown below the rows. */
  more?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Card className="overflow-hidden p-0">
      <CardHeader title={title} description={description} badge={badge}>
        {button}
      </CardHeader>
      {none ? (
        <p className="border-t px-5 py-4 text-muted-foreground max-md:px-4">{none}</p>
      ) : (
        <ul ref={list}>{children}</ul>
      )}
      {more}
    </Card>
  );
}

/**
 * The ref of a row. If the row has the focus when it is removed, the focus moves to the title of the
 * card, so that keyboard and screen reader users continue there.
 */
export const keepFocus = (row: HTMLLIElement) => () => {
  if (row.contains(document.activeElement)) {
    // The rows of a group are in a list of their own.
    row.closest(":has(h2)")?.querySelector("h2")?.focus();
  }
};

/** Added to the rows that belong to one row of a card. */
export const nestedStyle = "pl-10 max-md:pl-8";

export const rowStyle = "flex min-h-16 flex-wrap items-center gap-3 border-t px-5 py-3 max-md:px-4";

export function Row({
  title,
  text,
  badge,
  className,
  children,
}: {
  title: ReactNode;
  text?: ReactNode;
  badge?: ComponentProps<typeof Badge> | undefined;
  className?: string;
  /** The buttons. */
  children?: ReactNode;
}) {
  return (
    <li ref={keepFocus} tabIndex={-1} className={cn(rowStyle, className)}>
      <div className="min-w-0 flex-[1_1_15rem] wrap-anywhere">
        <div className="font-medium">{title}</div>
        <div className="text-muted-foreground empty:hidden">{text}</div>
      </div>
      {badge && <Badge {...badge} />}
      <div className="ml-auto flex gap-1 empty:hidden">{children}</div>
    </li>
  );
}

/** Text that an application or a program reads. */
export const code = "font-mono text-sm font-normal";
