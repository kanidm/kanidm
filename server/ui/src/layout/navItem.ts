/**
 * The style of every link and button in the sidebar. With the colours of a theme, only the current one
 * has a background of its own, and nothing is translucent.
 */
export const navItem =
  "flex min-h-10.5 w-full cursor-pointer items-center gap-3 rounded-md px-3 text-left font-medium text-sidebar-item hover:bg-sidebar-item-hover aria-pressed:bg-sidebar-item-current aria-pressed:text-sidebar-item-current-foreground aria-[current=page]:bg-sidebar-item-current aria-[current=page]:text-sidebar-item-current-foreground aria-disabled:cursor-not-allowed aria-disabled:opacity-55 branded:hover:underline branded:aria-disabled:opacity-100 branded:aria-pressed:font-semibold branded:aria-[current=page]:font-semibold";
