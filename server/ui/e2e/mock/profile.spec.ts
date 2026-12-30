import type { Page } from "@playwright/test";
import {
  ALICE,
  CODE,
  PASSWORD,
  expect,
  json,
  returnToPage,
  test,
  unlockedSession,
  unreachable,
} from "./api.ts";
import { checkAccessibility } from "./accessibility.ts";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const details = (page: Page) => page.getByRole("definition");
const alert = (page: Page) => page.getByRole("main").getByRole("alert");

/** Unlock in the dialog that is open. */
async function unlock(page: Page) {
  const dialog = page.getByRole("dialog", { name: "Unlock editing" });
  await dialog.getByLabel("Password").fill(PASSWORD);
  await dialog.getByLabel("Authenticator code").fill(CODE);
  await dialog.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(dialog).toHaveCount(0);
}

async function edit(page: Page) {
  await page.goto("/ui/profile");
  await button(page, "Edit").click();
  await expect(field(page, "Display name")).toBeFocused();
}

test("details", async ({ page, api }) => {
  api.profile.values = { ...api.profile.values, ext_badge_number: "<b>4711</b>" };
  await page.goto("/ui/profile");
  await expect(details(page)).toHaveText([
    "Alice",
    "alice",
    "<b>4711</b>",
    "alice@example.com Mainalice@example.org",
  ]);
  await expect(page.getByText(ALICE.uuid)).toBeVisible();

  api.profile.values = { name: "alice", displayname: "Alice" };
  await page.reload();
  await expect(details(page)).toHaveText(["Alice", "alice", "None"]);
});

test("unlock, then change some details", async ({ page, api }) => {
  await page.goto("/ui/profile");
  await button(page, "Edit").click();
  await unlock(page);
  await expect(field(page, "Display name")).toBeFocused();
  expect(api.profile.changes).toEqual([]);

  await field(page, "Display name").fill("Alice B");
  api.session = json({ ...unlockedSession(), display_name: "Alice B" });
  await page.keyboard.press("Enter");
  await expect(page.getByText("Saved", { exact: true })).toBeVisible();
  expect(api.profile.changes).toEqual([{ displayname: "Alice B" }]);
  await expect(details(page).first()).toHaveText("Alice B");
  await expect(page.getByText("Alice B")).toHaveCount(2);
  await expect(button(page, "Edit")).toBeFocused();
});

test("cancel changes nothing", async ({ page, api }) => {
  api.unlock();
  await edit(page);
  await field(page, "Display name").fill("Alice B");
  await button(page, "Cancel").click();
  await expect(details(page).first()).toHaveText("Alice");
  await expect(button(page, "Edit")).toBeFocused();

  // Neither does saving without changes.
  await button(page, "Edit").click();
  await button(page, "Save").click();
  await expect(button(page, "Edit")).toBeVisible();
  expect(api.profile.changes).toEqual([]);
});

test("email addresses", async ({ page, api }) => {
  api.unlock();
  await edit(page);
  await button(page, "Remove alice@example.com").click();
  await expect(button(page, "Add an address")).toBeFocused();
  await expect(page.getByRole("radio")).toBeChecked();
  await button(page, "Add an address").click();
  await expect(field(page, "Email address 2")).toBeFocused();
  await expect(button(page, "Remove the empty address")).toBeVisible();

  await button(page, "Save").click();
  await expect(alert(page)).toHaveText("Enter a full email address.");
  await expect(field(page, "Email address 2")).toBeFocused();
  await expect(field(page, "Email address 2")).toHaveAccessibleDescription(
    "Enter a full email address.",
  );
  expect(api.profile.changes).toEqual([]);

  await field(page, "Email address 2").fill("alice@example.net");
  await page.getByRole("radio", { name: "Main: email address 2" }).check();
  await button(page, "Save").click();
  await expect(details(page).last()).toHaveText("alice@example.net Mainalice@example.org");
  expect(api.profile.changes).toEqual([
    {
      mail: [
        { value: "alice@example.org", primary: false },
        { value: "alice@example.net", primary: true },
      ],
    },
  ]);
});

test("custom fields", async ({ page, api }) => {
  api.unlock();
  api.profile.values = { ...api.profile.values, ext_team: "A", ext_fixed: "Fixed" };
  api.profile.changeable.push("ext_team", "ext_floor");
  await edit(page);
  await expect(details(page)).toHaveText(["Fixed"]);
  await field(page, "ext_team").fill("");
  await field(page, "ext_floor").fill("3");
  await button(page, "Save").click();
  await expect(details(page)).toHaveText([/^Alice/, "alice", "Fixed", "3", "None", /^alice@/]);
  expect(api.profile.changes).toEqual([{ ext_floor: "3", ext_team: null }]);
});

test("only sends what the user changed", async ({ page, api }) => {
  api.unlock();
  api.profile.values = { ...api.profile.values, displayname: " Alice ", ext_team: "A" };
  api.profile.changeable.push("ext_team");
  await edit(page);
  await field(page, "ext_team").fill("B");
  await button(page, "Save").click();
  await expect(page.getByText("Saved", { exact: true })).toBeVisible();
  expect(api.profile.changes).toEqual([{ ext_team: "B" }]);
});

test("values that can't be used", async ({ page, api }) => {
  api.unlock();
  await edit(page);
  await field(page, "Display name").fill(" ");
  await field(page, "Username").fill("Alice B");
  await button(page, "Save").click();
  await expect(alert(page)).toHaveText([
    "Enter a display name.",
    "Use lowercase letters, numbers, dots, dashes or underscores, starting with a letter.",
  ]);
  await expect(field(page, "Display name")).toBeFocused();
  expect(api.profile.changes).toEqual([]);
});

test("values that somebody else has", async ({ page, api }) => {
  api.unlock();
  await edit(page);
  await field(page, "Username").fill("bob");
  await button(page, "Add an address").click();
  await field(page, "Email address 3").fill("bob@example.com");
  api.profile.answers.push(
    json({ error: "Attribute uniqueness error", conflicting_attributes: ["name", "mail"] }, 409),
  );
  await button(page, "Save").click();
  await expect(alert(page)).toHaveText([
    "That name is already in use.",
    "Somebody else already uses one of these addresses.",
  ]);
  await expect(field(page, "Username")).toBeFocused();
  await expect(page.locator("[aria-invalid=true]")).toHaveCount(2);
  await expect(field(page, "Email address 3")).toHaveAttribute("aria-invalid", "true");
});

test("editing locks while the form is open", async ({ page, api }) => {
  api.unlock();
  await edit(page);
  await field(page, "Display name").fill("Alice B");
  api.lock();
  await page.evaluate(returnToPage);
  const lapsed = page.getByText("Editing has locked again. Your changes are still here.");
  await expect(lapsed).toBeVisible();
  await expect(field(page, "Display name")).toHaveValue("Alice B");

  await button(page, "Save").click();
  await unlock(page);
  await expect(lapsed).toHaveCount(0);
  await expect(field(page, "Display name")).toHaveValue("Alice B");
  // Only the user can send them again.
  expect(api.profile.changes).toEqual([]);
  await button(page, "Save").click();
  await expect(page.getByText("Saved", { exact: true })).toBeVisible();
  expect(api.profile.changes).toEqual([{ displayname: "Alice B" }]);
});

test("the server refuses because editing has locked", async ({ page, api }) => {
  api.unlock();
  await edit(page);
  await field(page, "Display name").fill("Alice B");
  api.lock();
  await button(page, "Save").click();
  await expect(page.getByText("Editing has locked again. Your changes")).toBeVisible();
  await expect(alert(page)).toHaveCount(0);
  await expect(field(page, "Display name")).toHaveValue("Alice B");
});

test("other failures keep the changes", async ({ page, api }) => {
  api.unlock();
  await edit(page);
  await field(page, "Display name").fill("Alice B");
  for (const [answer, text] of [
    [json("accessdenied", 403), "You can't change all of these details yourself."],
    [json({ invalidattribute: "name" }, 400), "The server doesn't accept one of these values."],
    [unreachable, "Can't reach the server"],
  ] as const) {
    api.profile.answers.push(answer);
    await button(page, "Save").click();
    await expect(alert(page)).toContainText(text);
    await expect(field(page, "Display name")).toHaveValue("Alice B");
  }
});

test("details that can't be changed", async ({ page, api }) => {
  // The server only says so once editing is unlocked.
  api.profile.changeable = [];
  await page.goto("/ui/profile");
  await button(page, "Edit").click();
  await unlock(page);
  await expect(page.getByRole("main")).toContainText("You can't change these details yourself.");
  await expect(button(page, "Edit")).toHaveCount(0);

  api.profile.changeable = ["displayname"];
  await page.reload();
  await button(page, "Edit").click();
  await expect(page.getByRole("textbox")).toHaveCount(1);
  await expect(details(page)).toHaveText(["alice", /^alice@example.com/]);
});

test("read-only session", async ({ page, api }) => {
  api.session = json({ ...ALICE, privilege: { state: "read_only" } });
  await page.goto("/ui/profile");
  await button(page, "Edit").click();
  await expect(
    page.getByText("This session is read-only. Sign in again to make changes."),
  ).toBeVisible();
  await expect(page.getByRole("textbox")).toHaveCount(0);
});

test("an account that is not a person", async ({ page, api }) => {
  api.profile.answers.push(json("nomatchingentries", 404));
  await page.goto("/ui/profile");
  await expect(details(page)).toHaveText(["Alice", "alice", "None"]);
  await expect(page.getByRole("main")).toContainText("You can't change these details yourself.");
  await expect(alert(page)).toHaveCount(0);
});

test("failure, then success", async ({ page, api }) => {
  api.profile.answers.push(json("invalidstate", 500));
  await page.goto("/ui/profile");
  await expect(alert(page)).toBeVisible();
  await button(page, "Try again").click();
  await expect(details(page).first()).toHaveText("Alice");
});

for (const colorScheme of ["light", "dark"] as const) {
  test(`accessibility in the ${colorScheme} theme`, async ({ page, api }) => {
    await page.emulateMedia({ colorScheme });
    api.profile.values = { ...api.profile.values, ext_team: "x".repeat(80) };
    await page.goto("/ui/profile");
    await expect(details(page)).toHaveCount(4);
    await checkAccessibility(page);
    api.unlock();
    await edit(page);
    await field(page, "Display name").fill("");
    await button(page, "Add an address").click();
    await button(page, "Save").click();
    await expect(alert(page)).toHaveCount(2);
    await checkAccessibility(page);
    api.lock();
    await page.evaluate(returnToPage);
    await expect(page.getByText("Your changes are still here.")).toBeVisible();
    await checkAccessibility(page);
  });
}
