import type { Page } from "@playwright/test";
import {
  ALICE,
  CODE,
  PASSWORD,
  expect,
  json,
  returnToPage,
  test as base,
  unreachable,
} from "./api.ts";
import { checkAccessibility } from "./accessibility.ts";
import { CAROL } from "./directory.ts";
import { ELSEWHERE, HERE, application, login } from "./sessions.ts";

// The times of the mock API and of the page have to agree.
let fixed = new Date();
const test = base.extend<{ clock: void }>({
  clock: [
    async ({ page, api }, use) => {
      fixed = new Date();
      // What the mock API has is from the same time.
      api.sessions.reset(fixed);
      await page.clock.setFixedTime(fixed);
      await use();
    },
    { auto: true },
  ],
});
test.use({ timezoneId: "Europe/Berlin", locale: "en-GB" });

const PATH = "/ui/sessions";
const APPLICATIONS = `/v1/person/${ALICE.uuid}/_oauth2_sessions`;
const LOGINS = `/v1/account/${ALICE.uuid}/_user_auth_token`;

const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const main = (page: Page) => page.getByRole("main");
const alert = (page: Page) => page.getByRole("alert");
const dialog = (page: Page) => page.getByRole("dialog");
const toast = (page: Page, text: string) => page.getByRole("status").filter({ hasText: text });
/** The rows of the card with this title. */
const items = (page: Page, title: string) =>
  page
    .locator("div.rounded-xl", { has: page.getByRole("heading", { name: title, exact: true }) })
    .getByRole("listitem");
/** The button in this row. */
const signOut = (page: Page, title: string, row: number) =>
  items(page, title).nth(row).getByRole("button");
const confirm = (page: Page) => dialog(page).getByRole("button", { name: "Sign out" });
const day = (days: number, timeStyle?: "short") =>
  new Intl.DateTimeFormat("en-GB", {
    dateStyle: "long",
    timeStyle,
    timeZone: "Europe/Berlin",
  }).format(new Date(fixed.getTime() + days * 86_400_000));

test.describe("own sessions", () => {
  test("what is signed in", async ({ page }) => {
    await page.goto("/ui/");
    await page.getByRole("link", { name: "Sessions" }).click();
    await expect(page).toHaveURL(PATH);
    await expect(heading(page)).toHaveText("Sessions");
    await expect(heading(page)).toBeFocused();
    const applications = items(page, "Applications");
    await expect(applications).toHaveCount(4);
    // The latest is first.
    await expect(applications.nth(0)).toContainText("Grafana");
    await expect(applications.nth(0)).toContainText(`Last renewed ${day(0, "short")}`);
    await expect(applications.nth(0)).toContainText("Ends with your login");
    await expect(applications.nth(2)).toContainText(
      `Signed in ${day(-9, "short")}, last renewed on ${day(-6)}`,
    );
    await expect(applications.nth(2)).toContainText(`Ends on ${day(24)} if it isn't used`);
    await expect(applications.nth(3)).toContainText(
      `Signed in ${day(-42, "short")}, last renewed today`,
    );
    const logins = items(page, "Logins");
    await expect(logins).toHaveCount(2);
    await expect(logins.nth(0)).toContainText("This browser");
    await expect(logins.nth(0)).toContainText("Current");
    await expect(logins.nth(1)).toContainText("Another browser or device");
    await expect(logins.nth(1)).not.toContainText("Current");
  });

  test("yesterday depends on the time zone", async ({ page, api }) => {
    await page.clock.setFixedTime(new Date("2026-12-30T23:30:00Z"));
    api.sessions.applications = [
      // Shortly before and after midnight in Berlin, on the 31st.
      application(21, "Late", HERE, {
        authorised_at: "2026-12-01T00:00:00Z",
        issued_at: "2026-12-30T22:59:00.123456789Z",
      }),
      application(22, "Early", HERE, {
        authorised_at: "2026-12-02T00:00:00Z",
        issued_at: "2026-12-30T23:01:00Z",
      }),
    ];
    await page.goto(PATH);
    await expect(items(page, "Applications")).toContainText([
      /Early.*last renewed today/,
      /Late.*last renewed yesterday/,
    ]);
  });

  test("two devices on the same day can be told apart", async ({ page, api }) => {
    const mail = (number: number, authorised_at: string) =>
      application(number, "Mail", HERE, { authorised_at });
    api.sessions.applications = [
      mail(21, "2026-12-30T08:15:00Z"),
      mail(22, "2026-12-30T10:40:00Z"),
    ];
    await page.goto(PATH);
    await expect(items(page, "Applications")).toContainText([/at 11:40/, /at 09:15/]);
    await page.getByRole("button", { name: /^Sign out Mail, .* at 09:15$/ }).click();
    await expect(dialog(page)).toContainText("signed in to on 30 December 2026 at 09:15 loses");
    await confirm(page).click();
    await expect(items(page, "Applications")).toHaveCount(1);
    expect(api.sessions.ended).toEqual([expect.stringMatching(/21$/)]);
  });

  test("the clock of this computer doesn't matter", async ({ page }) => {
    // The other login ends in three hours, by the clock of the server.
    await page.clock.setFixedTime(new Date(Date.now() + 5 * 3_600_000));
    await page.goto(PATH);
    await expect(items(page, "Logins")).toHaveCount(2);
  });

  test("the list follows other devices, and says if it can't", async ({ page, api }) => {
    await page.clock.install();
    await page.goto(PATH);
    await expect(items(page, "Applications")).toHaveCount(4);
    api.sessions.end(ELSEWHERE);
    await page.clock.runFor(61_000);
    await expect(items(page, "Applications")).toHaveCount(2);
    await expect(items(page, "Logins")).toHaveCount(1);

    // An old list isn't presented as if it was current.
    await signOut(page, "Applications", 0).click();
    api.sessions.list = json("invalidstate", 500);
    await confirm(page).click();
    await expect(dialog(page)).toHaveCount(0);
    await expect(alert(page)).toContainText("The server couldn't complete the request");
    await expect(items(page, "Applications")).toHaveCount(0);
    api.sessions.list = null;
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(alert(page)).toHaveCount(0);
    await expect(items(page, "Applications")).toHaveCount(1);
  });

  test("sign out one of two devices, while editing is locked", async ({ page, api }) => {
    await page.goto(PATH);
    await signOut(page, "Applications", 2).click();
    await expect(dialog(page)).toHaveAccessibleName("Sign out Mail?");
    await expect(dialog(page)).toContainText(
      `The application that you signed in to on ${day(-9, "short")} loses its access. ` +
        "A service that already let it in can accept it for up to 15 more minutes. " +
        "If you use it again, it usually asks for your approval first.",
    );
    await expect(dialog(page).getByRole("button", { name: "Cancel" })).toBeFocused();
    await dialog(page).getByRole("button", { name: "Cancel" }).click();
    expect(api.sessions.ended).toEqual([]);

    const [, , desktop, phone] = await items(page, "Applications").allTextContents();
    expect(desktop).not.toBe(phone);
    await signOut(page, "Applications", 2).click();
    await confirm(page).click();
    await expect(toast(page, "Signed out")).toBeVisible();
    await expect(dialog(page)).toHaveCount(0);
    await expect(items(page, "Applications")).toHaveCount(3);
    await expect(items(page, "Applications").nth(2)).toHaveText(phone ?? "");
    expect(api.sessions.ended).toEqual([
      expect.stringMatching(new RegExp(`^${APPLICATIONS}/.*14$`)),
    ]);
  });

  test("an application that ends with the login", async ({ page }) => {
    await page.goto(PATH);
    await signOut(page, "Applications", 0).click();
    await expect(dialog(page)).toContainText("This application loses its access. A service");
  });

  test("sign out another login, and what was opened with it", async ({ page, api }) => {
    await page.goto(PATH);
    await signOut(page, "Logins", 1).click();
    await expect(dialog(page)).toHaveAccessibleName("Sign out this login?");
    await expect(dialog(page)).toContainText(
      "This also signs out Forgejo and Mail, which you signed in to with it. A service",
    );
    await confirm(page).click();
    await expect(items(page, "Logins")).toHaveCount(1);
    await expect(items(page, "Applications")).toHaveCount(2);
    await expect(heading(page)).toHaveText("Sessions");
    expect(api.sessions.ended).toEqual([`${LOGINS}/${ELSEWHERE}`]);
  });

  test("a login without applications", async ({ page, api }) => {
    api.sessions.applications = [];
    await page.goto(PATH);
    await expect(main(page)).toContainText("You aren't signed in to any applications.");
    await signOut(page, "Logins", 1).click();
    await expect(dialog(page)).toContainText(
      "This also signs out any applications that you signed in to with it.",
    );
    await expect(dialog(page)).toContainText("15 more minutes");
  });

  test("an application that signs in while the dialog is open", async ({ page, api }) => {
    await page.clock.install();
    await page.goto(PATH);
    await signOut(page, "Logins", 1).click();
    await expect(dialog(page)).toContainText("This also signs out Forgejo and Mail, which");
    api.sessions.applications = [application(31, "Notes", ELSEWHERE)];
    await page.clock.runFor(61_000);
    await expect(dialog(page)).toContainText("This also signs out Forgejo, Mail, and Notes, which");
  });

  test("sign out here", async ({ page, api }) => {
    await page.goto(PATH);
    await signOut(page, "Logins", 0).click();
    await expect(dialog(page)).toHaveAccessibleName("Sign out here?");
    await expect(dialog(page)).toContainText("This also signs out Grafana, which");
    await confirm(page).click();
    await expect(heading(page)).toHaveText("You're signed out");
    // This removed the cookies of the browser too.
    expect(api.sessions.ended).toEqual([]);
  });

  test("logins that ended aren't shown", async ({ page, api }) => {
    api.sessions.logins = [
      login(ELSEWHERE, 9),
      login("44444444-0000-4000-8000-000000000003", 1, { state: "revoked" }),
      login("44444444-0000-4000-8000-000000000004", 2, { state: "neverexpires" }),
      login(HERE, 1),
    ];
    await page.goto(PATH);
    await expect(items(page, "Logins")).toContainText([/This browser/, /No end date/]);
  });

  test("applications that registered themselves, or that the user can't see", async ({
    page,
    api,
  }) => {
    const registered = (unverified_label: string | null) => ({
      dynamic: {
        registration: "32323232-0000-4000-8000-000000000123",
        unverified_label,
        scopes: ["openid"],
        authorised_at: new Date().toISOString(),
      },
    });
    api.sessions.applications = [
      application(21, "Projects", null, registered("Assistant")),
      application(22, "Projects", null, registered(null)),
      application(23, "Hidden", HERE, { oauth_client_display_name: undefined }),
    ];
    await page.goto(PATH);
    await expect(items(page, "Applications").first()).not.toContainText("renewed");
    await expect(items(page, "Applications")).toContainText([
      /^AssistantConnected to Projects The app chose this name itself.*Signed in .* at .*Ends on/,
      /^App without a nameConnected to Projects/,
      /^An application that you can't see/,
    ]);
  });

  test("the server can't be reached", async ({ page, api }) => {
    api.sessions.list = unreachable;
    await page.goto(PATH);
    await expect(alert(page)).toContainText("Can't reach the server");
    api.sessions.list = null;
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(items(page, "Applications")).toHaveCount(4);
  });

  test("no answer, a refusal, and what has already ended", async ({ page, api }) => {
    await page.goto(PATH);
    await signOut(page, "Applications", 0).click();
    api.sessions.answers.push(unreachable, json("accessdenied", 403));
    await confirm(page).click();
    await expect(alert(page)).toHaveText(
      "The server didn't confirm this. Check the list before you try again.",
    );
    await confirm(page).click();
    await expect(alert(page).first()).toHaveText(
      "You don't have permission to do this. Nothing was signed out.",
    );
    // It ended in another tab.
    api.sessions.end(api.sessions.applications[0]?.id ?? "");
    await confirm(page).click();
    await expect(alert(page).first()).toHaveText(
      "The server can't find this any more. It has probably already ended.",
    );
    await dialog(page).getByRole("button", { name: "Cancel" }).click();
    await expect(items(page, "Applications")).toHaveCount(3);
  });

  test("signing out here can fail", async ({ page, api }) => {
    api.logout = json("invalidstate", 500);
    await page.goto(PATH);
    await signOut(page, "Logins", 0).click();
    await confirm(page).click();
    await expect(alert(page).first()).toContainText("The server couldn't complete the request.");
    await expect(dialog(page)).toBeVisible();
  });

  test("signing out here can fail after the server removed the cookies", async ({ page, api }) => {
    api.logout = async (route) => {
      api.session = json({ state: "anonymous" });
      await json("invalidstate", 500)(route);
    };
    await page.goto(PATH);
    await signOut(page, "Logins", 0).click();
    await confirm(page).click();
    await expect(heading(page)).toHaveText("You're signed out");
    await expect(alert(page)).toContainText("The server couldn't confirm that your session ended.");
  });

  test("the session ends from another device", async ({ page, api }) => {
    await page.goto(PATH);
    await expect(items(page, "Logins")).toHaveCount(2);
    api.session = json({ state: "expired" });
    await page.evaluate(returnToPage);
    await expect(heading(page)).toHaveText("Your session has ended");
  });
});

test.describe("applications of a person", () => {
  const person = async (page: Page) => {
    await page.goto(`/ui/people/${CAROL.id}`);
    await page.getByRole("tab", { name: "Applications" }).click();
  };
  test.beforeEach(({ api }) => api.directory.administer());

  test("sign one out, which needs editing", async ({ page, api }) => {
    await person(page);
    await expect(main(page)).toContainText(
      "Applications that can use the account of Carol Jones without asking them to sign in again.",
    );
    await expect(items(page, "Applications")).toHaveCount(4);
    await expect(items(page, "Applications").first()).toContainText("Ends with their login");
    await expect(main(page)).not.toContainText("Logins");
    await signOut(page, "Applications", 2).click();
    await dialog(page).getByLabel("Authenticator code").fill(CODE);
    await dialog(page).getByLabel("Password").fill(PASSWORD);
    await dialog(page).getByRole("button", { name: "Unlock", exact: true }).click();
    await expect(dialog(page)).toHaveAccessibleName("Sign out Mail?");
    await expect(dialog(page)).toContainText(
      `The application that Carol Jones signed in to on ${day(-9, "short")} loses its access.`,
    );
    await expect(dialog(page)).toContainText(
      "If Carol Jones uses it again, it usually asks for their approval first.",
    );
    await confirm(page).click();
    await expect(items(page, "Applications")).toHaveCount(3);
    expect(api.sessions.ended).toEqual([
      expect.stringMatching(new RegExp(`^/v1/person/${CAROL.id}/_oauth2_sessions/.*14$`)),
    ]);
  });

  test("editing locks again while the dialog is open", async ({ page, api }) => {
    api.unlock();
    await person(page);
    await signOut(page, "Applications", 0).click();
    api.lock();
    await page.evaluate(returnToPage);
    await expect(dialog(page)).toContainText("Editing has locked again.");
    await confirm(page).click();
    await expect(page.getByRole("dialog", { name: "Unlock editing" })).toBeVisible();
    expect(api.sessions.ended).toEqual([]);
  });

  test("without permission", async ({ page, api }) => {
    const denied = "You don't have permission to sign Carol Jones out of applications.";
    api.directory.changeable = ["displayname"];
    api.unlock();
    await person(page);
    await expect(main(page)).toContainText(denied);
    await expect(items(page, "Applications")).toHaveCount(4);
    await expect(items(page, "Applications").getByRole("button")).toHaveCount(0);

    api.directory.readable = api.directory.readable.filter((name) => name !== "oauth2_session");
    await person(page);
    await expect(main(page)).toContainText("You don't have permission to see this.");
  });

  test("none", async ({ page, api }) => {
    api.sessions.applications = [];
    await person(page);
    await expect(main(page)).toContainText("Carol Jones isn't signed in to any applications.");
  });
});

for (const theme of ["light", "dark"] as const) {
  test.describe(`accessibility in the ${theme} theme`, () => {
    test.use({ colorScheme: theme });

    test("page and dialogs", async ({ page }) => {
      await page.goto(PATH);
      await expect(items(page, "Applications")).toHaveCount(4);
      await checkAccessibility(page);
      for (const title of ["Applications", "Logins"]) {
        await signOut(page, title, 1).click();
        await checkAccessibility(page);
        await dialog(page).getByRole("button", { name: "Cancel" }).click();
      }
    });
  });
}
