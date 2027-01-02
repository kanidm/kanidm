import { cn } from "cn";
import { useTranslation } from "react-i18next";
import { THEMES, setTheme, useTheme, type Theme } from "@/theme/theme";
import { navItem } from "./navItem";

export function ThemeControl() {
  return <ThemeButtons theme={useTheme()} onChange={setTheme} />;
}

export function ThemeButtons({
  theme,
  onChange,
}: {
  theme: Theme;
  onChange?: (theme: Theme) => void;
}) {
  const { t } = useTranslation();
  const names = {
    light: t("theme.light"),
    dark: t("theme.dark"),
    system: t("theme.system"),
  };

  return (
    <fieldset
      aria-label={t("theme.label")}
      className="mb-1.5 flex min-w-0 gap-0.5 rounded-lg bg-sidebar-item-hover p-0.75 branded:gap-1.5 branded:p-0"
    >
      {THEMES.map((value) => (
        <button
          key={value}
          type="button"
          aria-pressed={theme === value}
          onClick={() => onChange?.(value)}
          className={cn(navItem, "min-h-9 justify-center px-0 text-sm")}
        >
          {names[value]}
        </button>
      ))}
    </fieldset>
  );
}
