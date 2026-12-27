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
  children,
}: {
  title: string;
  description: string;
  children?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 p-5">
      <div className="flex-[1_1_17.5rem]">
        <h2 tabIndex={-1} className="text-lg font-semibold outline-none">
          {title}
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
export function useMore() {
  const list = useRef<HTMLUListElement>(null);
  const [limit, setLimit] = useState(STEP);
  return {
    list,
    limit,
    reset: () => setLimit(STEP),
    showMore: () => {
      flushSync(() => setLimit(limit + STEP));
      // The button moves down, or is gone.
      const next = list.current?.children[limit];
      if (next instanceof HTMLElement) {
        next.focus();
      }
    },
  };
}

/** Shown below the rows for as long as there are more. */
export function MoreRows({ total, limit, showMore }: { total: number } & MoreState) {
  const { t } = useTranslation();
  return (
    total > limit && (
      <div className="flex items-center justify-between gap-3 border-t px-5 py-3 max-md:px-4">
        <p className="text-muted-foreground">{t("entries.shown", { shown: limit, total })}</p>
        <Button variant="outline" onClick={showMore}>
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
  button,
  none,
  list,
  more,
  children,
}: {
  title: string;
  description: string;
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
      <CardHeader title={title} description={description}>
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
    row.closest("ul")?.parentElement?.querySelector("h2")?.focus();
  }
};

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
