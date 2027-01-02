import { beforeEach, expect, it, vi } from "vitest";
import { forgetLinkToken, forgetLinkTokenOnLeave, linkToken, takeLinkToken } from "./linkToken";

const replaceState = vi.fn<History["replaceState"]>();
const open = (address: string) =>
  takeLinkToken(new URL(address, "https://idm.example.com"), { replaceState });

beforeEach(() => {
  forgetLinkToken();
  replaceState.mockReset();
});

it.each(["/ui/reset", "/ui/revoke", "/ui/signup/verify"] as const)(
  "takes the token out of %s",
  (path) => {
    open(`${path}?token=synthetic%2Dtoken&other=1`);
    expect(replaceState).toHaveBeenCalledExactlyOnceWith(null, "", path);
    expect(linkToken(path)).toBe("synthetic-token");
    expect(linkToken(path === "/ui/reset" ? "/ui/revoke" : "/ui/reset")).toBeNull();
    forgetLinkToken();
    expect(linkToken(path)).toBeNull();
  },
);

it("leaves other pages as they are", () => {
  open("/ui/login?token=synthetic-token");
  expect(replaceState).not.toHaveBeenCalled();
  open("/ui/reset?token=");
  expect(linkToken("/ui/reset")).toBeNull();
});

it("forgets the token if the user leaves before a page takes it", () => {
  const events = new EventTarget();
  const location = { pathname: "/ui/reset/" };
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion
  forgetLinkTokenOnLeave(Object.assign(events, { location }) as unknown as Window);

  open("/ui/reset?token=synthetic-token");
  events.dispatchEvent(new Event("popstate"));
  expect(linkToken("/ui/reset")).toBe("synthetic-token");
  location.pathname = "/ui/login";
  events.dispatchEvent(new Event("popstate"));
  expect(linkToken("/ui/reset")).toBeNull();

  open("/ui/reset?token=synthetic-token");
  events.dispatchEvent(new Event("pagehide"));
  expect(linkToken("/ui/reset")).toBeNull();
});
