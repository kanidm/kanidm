import { cn } from "cn";
import { ChevronRightIcon } from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";

/** Details that few people need, which are hidden at first. */
export function TechnicalDetails({
  className,
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  const [isOpen, setIsOpen] = useState(false);
  const id = useId();
  return (
    <div className={className}>
      <Button
        variant="link"
        size="inline"
        className="gap-1 px-0"
        aria-expanded={isOpen}
        aria-controls={id}
        onClick={() => setIsOpen(!isOpen)}
      >
        <ChevronRightIcon
          className={cn("size-4", isOpen && "rotate-90")}
          strokeWidth={1.8}
          aria-hidden
        />
        {t("entries.technicalDetails")}
      </Button>
      <div id={id} hidden={!isOpen}>
        {children}
      </div>
    </div>
  );
}
