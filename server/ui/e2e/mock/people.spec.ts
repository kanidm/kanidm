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
import { Authenticator } from "../authenticator.ts";
import { NARROW, checkAccessibility } from "./accessibility.ts";
import { ADMINS, CAROL, DAVE, EVERYBODY, STAFF, person } from "./directory.ts";

/** The user can manage people and groups. */
const test = base.extend<{ admin: void }>({
  admin: [
    async ({ api }, use) => {
      api.directory.administer();
      await use();
    },
    { auto: true },
  ],
});

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const link = (page: Page, name: string) => page.getByRole("link", { name, exact: true });
const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const main = (page: Page) => page.getByRole("main");
const alert = (page: Page) => page.getByRole("alert");
const dialog = (page: Page, name: string) => page.getByRole("dialog", { name });
const search = (page: Page) => page.getByRole("searchbox");
const toast = (page: Page, text: string) =>
  page.getByRole("status").filter({ hasText: new RegExp(`^${text}$`) });
const tab = async (page: Page, name: string) => {
  await page.getByRole("tab", { name }).click();
  return page.getByRole("tabpanel", { name });
};
const rows = (page: Page) => page.getByRole("rowheader").getByRole("link");

async function unlock(page: Page) {
  const unlocking = dialog(page, "Unlock editing");
  await unlocking.getByLabel("Password").fill(PASSWORD);
  await unlocking.getByLabel("Authenticator code").fill(CODE);
  await unlocking.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(unlocking).toHaveCount(0);
}

test.describe("list", () => {
  test("shows who can sign in", async ({ page, api }) => {
    api.directory.entries.push(
      person(3, "erin", "Erin", { mail: undefined, account_valid_from: "2090-04-05T00:00:00Z" }),
      person(4, "frank", "Frank", { account_expire: "2090-04-05T12:00:00Z" }),
    );
    await page.goto("/ui/");
    await link(page, "People").click();
    await expect(heading(page)).toHaveText("People");
    await expect(heading(page)).toBeFocused();
    await expect(page.getByRole("columnheader")).toHaveText(["Name", "Email", "Status"]);
    await expect(page.getByRole("row")).toHaveText([
      /^Name/,
      "Carol Jonescarolcarol@example.comActive",
      "Dave Smithdavedave@example.comExpired",
      "ErinerinNoneStarts Apr 5, 2090",
      "Frankfrankfrank@example.comEnds Apr 5, 2090",
    ]);
    await link(page, "Dave Smith").click();
    await expect(page).toHaveURL(`/ui/people/${DAVE.id}`);
    await expect(heading(page)).toHaveText("Dave Smith");
    await expect(page.getByRole("banner")).toContainText("People / Dave Smith");
    await page.getByRole("banner").getByRole("link", { name: "People" }).click();
    await expect(heading(page)).toHaveText("People");
  });

  test("has a search and pages, which return with the page", async ({ page, api }) => {
    for (let number = 100; number < 130; number += 1) {
      api.directory.entries.push(person(number, `p${number}`, `Person ${number}`));
    }
    await page.goto("/ui/people");
    await expect(main(page)).toContainText("1–25 of 32");
    await expect(button(page, "Previous")).toBeDisabled();
    await button(page, "Next").click();
    await expect(main(page)).toContainText("26–32 of 32");
    await expect(rows(page)).toHaveCount(7);
    await expect(button(page, "Next")).toBeDisabled();
    await link(page, "Person 129").click();
    await expect(heading(page)).toHaveText("Person 129");
    await page.goBack();
    await expect(main(page)).toContainText("26–32 of 32");

    await expect(search(page)).toHaveAttribute("placeholder", "Name or username");
    await search(page).fill(' "SMITH" ');
    await expect(main(page)).toContainText('Nothing here matches ""SMITH"".');
    await button(page, "Clear search").click();
    await expect(rows(page)).toHaveCount(25);
    await search(page).fill("smith");
    await expect(rows(page)).toHaveText(["Dave Smith"]);
    // The address can be seen by others.
    await expect(page).toHaveURL("/ui/people");
    await link(page, "Dave Smith").click();
    await expect(heading(page)).toHaveText("Dave Smith");
    await page.goBack();
    await expect(search(page)).toHaveValue("smith");
    await expect(rows(page)).toHaveText(["Dave Smith"]);
  });

  test("goes back to a page that exists", async ({ page, api }) => {
    for (let number = 100; number < 124; number += 1) {
      api.directory.entries.push(person(number, `p${number}`, `Person ${number}`));
    }
    await page.goto("/ui/people");
    await button(page, "Next").click();
    await expect(rows(page)).toHaveCount(1);
    api.directory.entries.pop();
    await page.reload();
    await expect(rows(page)).toHaveCount(25);
  });

  test("only searches and shows what the user can read", async ({ page, api }) => {
    api.directory.readable = ["class", "name", "spn", "uuid"];
    await page.goto("/ui/people");
    await expect(page.getByRole("columnheader")).toHaveText(["Name"]);
    await expect(rows(page)).toHaveText(["carol", "dave"]);
    await expect(search(page)).toHaveAttribute("placeholder", "Username");
    await search(page).fill("dav");
    await expect(rows(page)).toHaveText(["dave"]);
    expect(api.directory.filters.at(-1)).toBe('(name co "dav")');
  });

  test("what the user can't do", async ({ page, api }) => {
    const none = { view: false, create: false };
    const others = { group: none, oauth2_client: none, service_account: none };
    api.directory.administration = { person: { view: true, create: false }, ...others };
    await page.goto("/ui/people");
    await expect(rows(page)).toHaveCount(2);
    await expect(button(page, "New person")).toHaveCount(0);
    await expect(link(page, "Groups")).toHaveCount(0);

    // Nobody else is there yet.
    api.directory.administration = { person: { view: false, create: true }, ...others };
    api.directory.entries = [];
    await page.reload();
    await expect(link(page, "People")).toBeVisible();
    await expect(main(page)).toContainText("No people yet");
    await expect(button(page, "New person")).toBeVisible();

    api.directory.administration = { person: none, ...others };
    await page.reload();
    await expect(main(page)).toContainText("You can't view people");
    await expect(link(page, "People")).toHaveCount(0);
    await expect(page.getByText("Administration")).toHaveCount(0);
  });

  test("another account in the same tab", async ({ page, api }) => {
    await page.goto("/ui/people");
    await search(page).fill("carol");
    await expect(rows(page)).toHaveCount(1);
    await page.reload();
    await expect(search(page)).toHaveValue("carol");
    api.session = json({ ...ALICE, uuid: DAVE.id });
    await page.evaluate(returnToPage);
    await expect(search(page)).toHaveValue("");
    expect(api.directory.filters.at(-1)).not.toContain("carol");
  });

  test("no list", async ({ page, api }) => {
    api.directory.entries = [];
    await page.goto("/ui/people");
    await expect(main(page)).toContainText("No people yet");

    api.directory.list = json("resourcelimit", 400);
    await page.reload();
    await expect(main(page)).toContainText("Too many people to list");

    api.directory.list = json("databaseerror", 500);
    await page.reload();
    await expect(alert(page)).toContainText("Couldn't load people");

    api.directory.list = unreachable;
    await page.reload();
    await expect(alert(page)).toContainText("The server didn't respond. Nothing has been changed.");
    api.directory.list = null;
    await button(page, "Try again").click();
    await expect(main(page)).toContainText("No people yet");
  });
});

test.describe("create", () => {
  const creating = (page: Page) => dialog(page, "New person");

  test("a person", async ({ page, api }) => {
    await page.goto("/ui/people");
    await button(page, "New person").click();
    await unlock(page);
    await expect(field(page, "Display name")).toBeFocused();
    expect(api.directory.changes).toEqual([]);

    await button(page, "Create").click();
    await expect(alert(page)).toHaveText(["Enter a display name.", /^Use lowercase letters/]);
    await expect(field(page, "Display name")).toBeFocused();
    await field(page, "Display name").fill("Erin Doe");
    await field(page, "Username").fill("carol");
    await field(page, "Email address").fill("erin");
    await button(page, "Create").click();
    await expect(alert(page)).toHaveText("Enter a full email address.");
    await field(page, "Email address").fill("erin@example.com");
    await button(page, "Create").click();
    await expect(alert(page)).toHaveText("That name is already in use.");
    await expect(field(page, "Username")).toBeFocused();
    await field(page, "Username").fill("erin");
    await page.keyboard.press("Enter");

    await expect(heading(page)).toHaveText("Erin Doe");
    await expect(toast(page, "Created")).toBeVisible();
    expect(api.directory.changes.at(-1)).toEqual([
      "POST",
      "/scim/v1/Person",
      {
        displayname: "Erin Doe",
        name: "erin",
        mail: [{ value: "erin@example.com", primary: true }],
      },
    ]);
  });

  for (const [name, answer, text] of [
    ["refused", json("accessdenied", 403), "You don't have permission to create people."],
    ["not accepted", json("invalidattribute", 400), "The server doesn't accept one of these"],
    ["no answer", unreachable, "The server didn't confirm whether Erin was created."],
    ["failed", json("databaseerror", 500), "The server couldn't complete the request."],
  ] as const) {
    test(name, async ({ page, api }) => {
      api.unlock();
      await page.goto("/ui/people");
      await button(page, "New person").click();
      await field(page, "Display name").fill("Erin");
      await field(page, "Username").fill("erin");
      api.directory.answers.push(answer);
      await button(page, "Create").click();
      await expect(alert(page)).toContainText(text);
      await expect(field(page, "Username")).toHaveValue("erin");
      expect(api.directory.changes).toHaveLength(1);
    });
  }

  test("a late answer after leaving the page", async ({ page, api }) => {
    api.unlock();
    await page.goto(`/ui/people/${CAROL.id}`);
    await link(page, "People").first().click();
    await button(page, "New person").click();
    await field(page, "Display name").fill("Erin");
    await field(page, "Username").fill("erin");
    const answered = Promise.withResolvers<void>();
    api.directory.answers.push(async (route) => {
      await answered.promise;
      await json({ id: DAVE.id })(route);
    });
    await button(page, "Create").click();
    await page.goBack();
    await expect(heading(page)).toHaveText("Carol Jones");
    // The client asks for the person again once it has the answer.
    const refreshed = page.waitForResponse((response) =>
      response.url().includes(`/Person/${CAROL.id}`),
    );
    answered.resolve();
    await refreshed;
    await expect(page).toHaveURL(`/ui/people/${CAROL.id}`);
  });

  test("after editing has locked again", async ({ page, api }) => {
    api.unlock();
    await page.goto("/ui/people");
    await button(page, "New person").click();
    await field(page, "Display name").fill("Erin");
    await field(page, "Username").fill("erin");
    api.lock();
    await button(page, "Create").click();
    await expect(creating(page)).toContainText("Editing has locked again.");
    await button(page, "Create").click();
    await unlock(page);
    // The user has to confirm it again.
    expect(api.directory.changes).toHaveLength(1);
    await expect(field(page, "Username")).toHaveValue("erin");
    await button(page, "Create").click();
    await expect(heading(page)).toHaveText("Erin");
  });
});

test.describe("person", () => {
  const PATH = `/ui/people/${CAROL.id}`;
  const details = (page: Page) => page.getByRole("definition");

  test("details", async ({ page, api }) => {
    api.directory.readable = [...api.directory.readable, "ext_team"];
    Object.assign(api.directory.entries[0] ?? {}, { ext_team: "<b>A</b>", description: "Notes" });
    await page.goto(PATH);
    await expect(heading(page)).toHaveText("Carol Jones");
    await expect(main(page)).toContainText("carol@example.com");
    await expect(details(page)).toHaveText([
      "Carol Jones",
      "carol",
      "Caroline Jones",
      "carol@example.com",
      "Notes",
      "No start date",
      "No end date",
      "<b>A</b>",
      CAROL.id,
    ]);
    await expect(page).toHaveTitle("Carol Jones – \u2068Example\u2069");
  });

  test("change details", async ({ page, api }) => {
    await page.goto(PATH);
    await button(page, "Edit").click();
    await unlock(page);
    await expect(field(page, "Display name")).toBeFocused();
    await expect(button(page, "Delete")).toHaveCount(0);
    await field(page, "Legal name").fill("");
    await field(page, "Valid from").fill("2030-05-01T10:00");
    await field(page, "Valid until").fill("2030-04-01T10:00");
    await button(page, "Save").click();
    await expect(alert(page)).toHaveText("Choose a time after the start.");
    await expect(field(page, "Valid until")).toBeFocused();
    expect(api.directory.changes).toEqual([]);

    // A mistake must not remove the date.
    await field(page, "Valid until").evaluate((input: HTMLInputElement) => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(
        input,
        "20300-06-01T10:00",
      );
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await button(page, "Save").click();
    await expect(alert(page)).toHaveText("Enter a full date and time.");
    expect(api.directory.changes).toEqual([]);

    // Changes stay while the user looks at something else.
    await tab(page, "Groups");
    await tab(page, "Details");
    await expect(field(page, "Legal name")).toHaveValue("");
    await field(page, "Valid until").fill("2030-06-01T10:00");
    await button(page, "Save").click();
    await expect(toast(page, "Saved")).toBeVisible();
    const utc = await page.evaluate(() => [
      new Date("2030-05-01T10:00").toISOString(),
      new Date("2030-06-01T10:00").toISOString(),
    ]);
    expect(api.directory.changes).toEqual([
      [
        "PUT",
        "/scim/v1/Entry",
        {
          id: CAROL.id,
          extAccessCheck: true,
          legalname: null,
          account_valid_from: utc[0],
          account_expire: utc[1],
        },
      ],
    ]);
    await expect(details(page).nth(2)).toHaveText("None");
    await expect(button(page, "Edit")).toBeFocused();
  });

  test("a username that somebody has", async ({ page, api }) => {
    api.unlock();
    await page.goto(PATH);
    await button(page, "Edit").click();
    await field(page, "Username").fill("dave");
    await button(page, "Save").click();
    await expect(alert(page)).toHaveText("That name is already in use.");
    await expect(field(page, "Username")).toBeFocused();
    await field(page, "Username").fill("carola");
    await button(page, "Save").click();
    await expect(main(page)).toContainText("carola@example.com");
  });

  test("groups", async ({ page, api }) => {
    await page.goto(PATH);
    const groups = (await tab(page, "Groups")).getByRole("listitem");
    // The server decides who is in this one.
    await expect(groups).toHaveText([EVERYBODY.name, "staffEverybody at workRemove"]);
    await button(page, "Add to group").click();
    await unlock(page);
    const adding = dialog(page, "Add to a group");
    await expect(field(page, "Group")).toBeFocused();
    await button(page, "Add").click();
    await expect(alert(page)).toHaveText("Enter a name.");
    await field(page, "Group").fill("nobody");
    await button(page, "Add").click();
    await expect(alert(page)).toHaveText("No group has this name. Check it, then try again.");
    // This group isn't suggested, but the user can enter its name.
    await field(page, "Group").fill(EVERYBODY.name);
    await button(page, "Add").click();
    await expect(alert(page)).toHaveText(
      "The server decides who is in this group. Choose another group.",
    );
    expect(api.directory.changes).toEqual([]);
    await field(page, "Group").fill("people_admins");
    await page.getByRole("option", { name: "idm_people_admins" }).click();
    await expect(field(page, "Group")).toHaveValue("idm_people_admins");
    await button(page, "Add").click();
    await expect(adding).toHaveCount(0);
    await expect(toast(page, "Added")).toBeVisible();
    expect(api.directory.changes.at(-1)).toEqual([
      "POST",
      `/v1/group/${ADMINS.id}/_attr/member`,
      [CAROL.id],
    ]);
    await expect(groups).toHaveCount(3);

    await button(page, "Remove staff").click();
    await expect(dialog(page, "Remove Carol Jones from staff?")).toBeVisible();
    // Holding Enter must not confirm it.
    await expect(button(page, "Cancel")).toBeFocused();
    await button(page, "Remove").click();
    await expect(toast(page, "Removed")).toBeVisible();
    expect(api.directory.changes.at(-1)).toEqual([
      "DELETE",
      `/v1/group/${STAFF.id}/_attr/member`,
      [CAROL.id],
    ]);
    await expect(groups).toHaveCount(2);

    await link(page, EVERYBODY.name).click();
    await expect(heading(page)).toHaveText(EVERYBODY.name);
    await page.goBack();
    await expect(groups).toHaveCount(2);
  });

  test("an end that is too late for the form", async ({ page, api }) => {
    const account_expire = "9999-12-31T23:00:00Z";
    Object.assign(api.directory.entries.find(({ id }) => id === CAROL.id) ?? {}, {
      account_expire,
    });
    api.unlock();
    await page.goto(PATH);
    await button(page, "Edit").click();
    await field(page, "Display name").fill("Carol J");
    await button(page, "Save").click();
    await expect(toast(page, "Saved")).toBeVisible();
    expect(api.directory.changes.at(-1)?.[2]).not.toHaveProperty("account_expire");
  });

  test("an end that passed while the page was open", async ({ page, api }) => {
    api.unlock();
    await page.goto(PATH);
    await expect(main(page)).toContainText("Active");
    const saved = Date.now() + 5 * 60_000;
    await page.clock.setSystemTime(saved);
    await button(page, "Edit").click();
    const until = await page.evaluate(
      (time) => {
        const date = new Date(time);
        return new Date(time - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
      },
      saved - 2 * 60_000,
    );
    await field(page, "Valid until").fill(until);
    await button(page, "Save").click();
    await expect(main(page)).toContainText("Expired");
  });

  test("no answer about what the user can manage", async ({ page }) => {
    await page.route("**/v1/self/_administration", unreachable);
    await page.goto(PATH);
    const panel = await tab(page, "Groups");
    await expect(panel).toContainText("Can't reach the server");
    await page.unroute("**/v1/self/_administration");
    await panel.getByRole("button", { name: "Try again" }).click();
    await expect(panel.getByRole("listitem")).toHaveCount(2);
  });

  test("groups that the user can't manage", async ({ page, api }) => {
    api.directory.administration.group = { view: false, create: false };
    await page.goto(PATH);
    const panel = await tab(page, "Groups");
    await expect(panel).toContainText("You don't have permission to change them.");
    await expect(panel.getByRole("listitem")).toHaveText([
      "idm_all_persons@example.com",
      "staff@example.com",
    ]);
    await expect(panel.getByRole("button")).toHaveCount(0);

    api.directory.readable = ["class", "name", "uuid"];
    await page.reload();
    await expect(panel).toContainText("You don't have permission to see this person's groups.");
  });

  test("a link to reset credentials", async ({ page, api, context }) => {
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    await page.goto(PATH);
    await tab(page, "Credentials");
    await button(page, "Create reset link").click();
    await unlock(page);
    await field(page, "Link works for").selectOption("8 hours");
    await button(page, "Create link").click();
    await expect(dialog(page, "Reset link for Carol Jones")).toContainText("It works until");
    expect(api.directory.changes.map(([method, path]) => [method, path])).toEqual([
      ["GET", `/v1/person/${CAROL.id}/_credential/_update_intent/28800`],
    ]);
    await button(page, "Copy link").click();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
      `${new URL(page.url()).origin}/ui/reset?token=synthetic-reset`,
    );
    await button(page, "Done").click();
    await expect(page.getByText("synthetic-reset")).toHaveCount(0);
    await expect(button(page, "Create reset link")).toBeFocused();
  });

  for (const status of [403, 500] as const) {
    const isKept = status === 500;
    test(`${isKept ? "keeps" : "hides"} the details if loading them again fails (${status})`, async ({
      page,
    }) => {
      await page.goto(PATH);
      await expect(heading(page)).toHaveText("Carol Jones");
      let count = 0;
      await page.route(`**/scim/v1/Person/${CAROL.id}*`, (route) => {
        count += 1;
        return json(isKept ? "backend" : "accessdenied", status)(route);
      });
      await page.evaluate(returnToPage);
      await expect.poll(() => count).toBeGreaterThan(0);
      await page.waitForLoadState("networkidle");
      if (isKept) {
        await expect(heading(page)).toHaveText("Carol Jones");
      } else {
        await expect(alert(page)).toBeVisible();
        await expect(main(page)).not.toContainText("Carol Jones");
      }
    });
  }

  test("delete", async ({ page, api }) => {
    await page.goto(PATH);
    await button(page, "Delete").click();
    await unlock(page);
    const deleting = dialog(page, "Delete Carol Jones?");
    await expect(deleting.getByRole("button", { name: "Cancel" })).toBeFocused();
    await deleting.getByRole("button", { name: "Cancel" }).click();
    expect(api.directory.changes).toEqual([]);

    await button(page, "Delete").click();
    api.directory.answers.push(json("accessdenied", 403));
    await deleting.getByRole("button", { name: "Delete" }).click();
    await expect(alert(page)).toHaveText(
      "You don't have permission to delete Carol Jones. Nothing was deleted.",
    );
    await deleting.getByRole("button", { name: "Delete" }).click();
    await expect(heading(page)).toHaveText("People");
    await expect(toast(page, "Moved to the recycle bin")).toBeVisible();
    await expect(rows(page)).toHaveText(["Dave Smith"]);
    expect(api.directory.changes.at(-1)).toEqual(["DELETE", `/scim/v1/Entry/${CAROL.id}`, null]);

    await page.goBack();
    await expect(heading(page)).toHaveText("Person not found");
    await link(page, "Go to people").click();
    await expect(heading(page)).toHaveText("People");
  });

  test("what the user can't change", async ({ page, api }) => {
    api.directory.changeable = [];
    api.directory.canDelete = false;
    await page.goto(PATH);
    await button(page, "Delete").click();
    await unlock(page);
    await expect(toast(page, "You don't have permission to delete this person.")).toBeVisible();
    await expect(button(page, "Delete")).toHaveCount(0);
    await expect(button(page, "Edit")).toHaveCount(0);
    await expect(main(page)).toContainText("You don't have permission to change these details.");
    await tab(page, "Groups");
    await expect(page.getByRole("button", { name: /^Remove/ })).toHaveCount(0);
    await expect(await tab(page, "Credentials")).toContainText(
      "You don't have permission to create a link for this person.",
    );
    await expect(button(page, "Create reset link")).toHaveCount(0);
  });

  test("from another directory", async ({ page, api }) => {
    Object.assign(api.directory.entries[0] ?? {}, { class: ["person", "sync_object"] });
    await page.goto(PATH);
    await expect(main(page)).toContainText("Managed elsewhere");
    await expect(main(page)).toContainText("This person comes from another directory.");
    await expect(button(page, "Edit")).toHaveCount(0);
    await expect(button(page, "Delete")).toHaveCount(0);
  });

  test("the user can't delete their own account", async ({ page }) => {
    await page.goto(`/ui/people/${ALICE.uuid}`);
    await expect(heading(page)).toHaveText("Alice");
    await expect(button(page, "Edit")).toBeVisible();
    await expect(button(page, "Delete")).toHaveCount(0);
  });

  test("not a person", async ({ page }) => {
    for (const id of [STAFF.id, "carol", "x%2Fy"]) {
      await page.goto(`/ui/people/${id}`);
      await expect(heading(page)).toHaveText("Person not found");
    }
  });

  test("read-only session", async ({ page, api }) => {
    api.session = json({ ...ALICE, privilege: { state: "read_only" } });
    await page.goto(PATH);
    await button(page, "Delete").click();
    await expect(page.getByText("This session is read-only.")).toBeVisible();
  });

  test("what the user can do has changed since the last time", async ({ page, api }) => {
    api.unlock();
    await page.goto(PATH);
    await expect(button(page, "Delete")).toBeVisible();
    api.lock();
    await page.evaluate(returnToPage);
    await expect(button(page, "Unlock editing")).toBeVisible();
    api.directory.canDelete = false;
    await button(page, "Delete").click();
    await unlock(page);
    await expect(toast(page, "You don't have permission to delete this person.")).toBeVisible();
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });

  test("unlocking goes on if the page can't load the person meanwhile", async ({ page, api }) => {
    const authenticator = await Authenticator.create(page);
    api.login.keyId = await authenticator.addKey();
    api.login.unlockMethod = "passkey";
    await authenticator.setPresent(false);
    api.unlock();
    await page.goto(PATH);
    await button(page, "Edit").click();
    await field(page, "Display name").fill("Caroline");

    const address = new RegExp(`/scim/v1/Person/${CAROL.id}`);
    let fail = () => {};
    const isReady = new Promise<void>((resolve) => {
      fail = resolve;
    });
    await page.route(address, async (route) => {
      await isReady;
      await json("backend", 500)(route);
    });
    api.lock();
    await page.evaluate(returnToPage);
    await expect(main(page)).toContainText("Editing has locked again.");
    await button(page, "Save").click();
    const unlocking = dialog(page, "Unlock editing");
    await unlocking.getByRole("button", { name: "Use passkey" }).click();
    await expect(unlocking.getByRole("status")).toHaveText("Waiting for your passkey…");
    fail();
    // The form is gone, but the server has not refused anything.
    await expect(page.locator("main").getByText("The server couldn't complete")).toBeAttached();
    await expect(page.locator("main form")).toHaveCount(0);
    await page.waitForTimeout(300);
    await expect(unlocking.getByRole("status")).toHaveText("Waiting for your passkey…");
    await page.unroute(address);
    // The simulated authenticator only answers requests from after this.
    await authenticator.setPresent(true);
    await unlocking.getByRole("button", { name: "Cancel" }).click();
    await unlocking.getByRole("button", { name: "Use passkey" }).click();
    await expect(unlocking).toHaveCount(0);
    await expect(page.getByRole("timer")).toBeVisible();
    await expect(button(page, "Edit")).toBeVisible();
    expect(api.directory.changes).toEqual([]);
  });

  test("editing that locks while something loads", async ({ page, api }) => {
    api.unlock();
    await page.goto(PATH);
    await expect(button(page, "Edit")).toBeVisible();
    api.lock();
    await page.evaluate(returnToPage);
    await expect(button(page, "Unlock editing")).toBeVisible();
    await button(page, "Edit").click();
    await dialog(page, "Unlock editing").getByRole("button", { name: "Not now" }).click();
    // Unlocking for something else does not open the form.
    await button(page, "Unlock editing").click();
    await unlock(page);
    await expect(button(page, "Edit")).toBeVisible();
    await expect(page.getByRole("textbox")).toHaveCount(0);
  });
});

for (const theme of ["light", "dark"] as const) {
  test.describe(`accessibility in the ${theme} theme`, () => {
    test.use({ colorScheme: theme });

    test("list", async ({ page }) => {
      await page.goto("/ui/people");
      await expect(rows(page)).toHaveCount(2);
      await checkAccessibility(page);
      await search(page).fill("nobody");
      await expect(main(page)).toContainText("No matches");
      await checkAccessibility(page);
    });

    test("person", async ({ page, api }) => {
      api.unlock();
      await page.goto(`/ui/people/${CAROL.id}`);
      await expect(heading(page)).toHaveText("Carol Jones");
      await checkAccessibility(page);
      for (const name of ["Groups", "Credentials", "Applications"]) {
        await expect(await tab(page, name)).toContainText("Carol Jones");
        await checkAccessibility(page);
      }
      await tab(page, "Details");
      await button(page, "Edit").click();
      await checkAccessibility(page);
    });

    test("dialogs", async ({ page, api }) => {
      api.unlock();
      await page.setViewportSize(NARROW);
      await page.goto("/ui/people");
      await button(page, "New person").click();
      await button(page, "Create").click();
      await expect(alert(page)).toHaveCount(2);
      await checkAccessibility(page);
      await button(page, "Cancel").click();
      await page.goto(`/ui/people/${CAROL.id}`);
      await tab(page, "Groups");
      await button(page, "Add to group").click();
      await field(page, "Group").fill("admins");
      await expect(page.getByRole("option")).toHaveCount(1);
      await checkAccessibility(page, { hasSuggestions: true });
    });
  });
}
