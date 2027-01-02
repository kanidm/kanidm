/** The pages that emailed links open. */
export type LinkPath = "/ui/reset" | "/ui/revoke" | "/ui/signup/verify";
const PATHS: readonly string[] = ["/ui/reset", "/ui/revoke", "/ui/signup/verify"];

/** Only until the page takes it. */
let link: { path: string; token: string } | null = null;

/**
 * Take the token of an emailed link out of the address. This has to run before everything else, so
 * that the address with the token does not stay in the history, and nothing else here reads it.
 */
export function takeLinkToken(
  { pathname, search }: Pick<Location, "pathname" | "search">,
  history: Pick<History, "replaceState">,
): void {
  const path = pathname.replace(/\/$/, "");
  if (PATHS.includes(path) && search) {
    const token = new URLSearchParams(search).get("token");
    history.replaceState(null, "", path);
    link = token ? { path, token } : null;
  }
}

/** The token that the page was opened with. */
export function linkToken(path: LinkPath): string | null {
  return link?.path === path ? link.token : null;
}

/**
 * Forget the token if the user leaves before a page takes it, as the page can wait for the server
 * first. The browser can keep a page that the user left, and show it again.
 */
export function forgetLinkTokenOnLeave(
  window: Pick<Window, "addEventListener" | "location">,
): void {
  window.addEventListener("pagehide", forgetLinkToken);
  window.addEventListener("popstate", () => {
    if (link && window.location.pathname.replace(/\/$/, "") !== link.path) {
      forgetLinkToken();
    }
  });
}

/** Nothing else can use the token from here on. */
export function forgetLinkToken(): void {
  link = null;
}
