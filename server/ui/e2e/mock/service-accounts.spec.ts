import type { Page } from "@playwright/test";
import {
  CODE,
  type MockApi,
  PASSWORD,
  expect,
  json,
  returnToPage,
  test as base,
  unreachable,
} from "./api.ts";
import { NARROW, checkAccessibility } from "./accessibility.ts";
import {
  ADMINS,
  ANONYMOUS,
  BACKUP,
  CAROL,
  DEPLOY,
  OLD_SCRIPT,
  ROBOT,
  STAFF,
  serviceAccount,
} from "./directory.ts";
import { SHORT_TOKEN, TOKEN } from "./tokens.ts";

/** The user can do everything with service accounts, and has unlocked editing. */
const test = base.extend<{ admin: void }>({
  admin: [
    async ({ api }, use) => {
      api.directory.administer();
      api.unlock();
      await use();
    },
    { auto: true },
  ],
});
// This is not UTC, so that a time in the wrong zone shows.
test.use({ timezoneId: "Europe/Berlin" });

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const link = (page: Page, name: string) => page.getByRole("link", { name, exact: true });
const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const main = (page: Page) => page.getByRole("main");
const alert = (page: Page) => page.getByRole("alert");
const dialog = (page: Page, name?: string) => page.getByRole("dialog", name ? { name } : {});
const search = (page: Page) => page.getByRole("searchbox");
const rows = (page: Page) => page.getByRole("rowheader").getByRole("link");
const details = (page: Page) => page.getByRole("definition");
const toast = (page: Page, text: string) =>
  page.getByRole("status").filter({ hasText: new RegExp(`^${text}$`) });
const tab = async (page: Page, name: string) => {
  await page.getByRole("tab", { name }).click();
  return page.getByRole("tabpanel", { name });
};
const tokens = (page: Page) =>
  page.getByRole("tabpanel", { name: "API tokens" }).getByRole("listitem");
const PATH = `/ui/service-accounts/${ROBOT.id}`;
const API = `/v1/service_account/${ROBOT.id}/_api_token`;

const change = (api: MockApi, id: string, attributes: object) =>
  Object.assign(api.directory.entries.find((entry) => entry.id === id) ?? {}, attributes);

/** Administrators can't create tokens, or see when an account is valid. */
function asAdministrator({ directory }: MockApi) {
  directory.readable = directory.readable.filter((name) => !name.startsWith("account_"));
  directory.changeable = ["displayname", "entry_managed_by", "mail", "name"];
  directory.removable = ["api_token_session"];
}

/** Whoever manages an account can't decide who does, and administers nothing else. */
function asManager({ directory }: MockApi) {
  const none = { view: false, create: false };
  directory.administration = {
    person: none,
    group: none,
    oauth2_client: none,
    service_account: { view: true, create: false },
  };
  directory.changeable = [
    "account_expire",
    "account_valid_from",
    "api_token_session",
    "displayname",
  ];
  directory.canDelete = false;
}

async function unlock(page: Page) {
  const unlocking = dialog(page, "Unlock editing");
  await unlocking.getByLabel("Password").fill(PASSWORD);
  await unlocking.getByLabel("Authenticator code").fill(CODE);
  await unlocking.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(unlocking).toHaveCount(0);
}

test.describe("list", () => {
  test("shows who manages them and how many tokens they have", async ({ page, api }) => {
    await page.goto("/ui/");
    await link(page, "Service accounts").click();
    await expect(heading(page)).toHaveText("Service accounts");
    await expect(heading(page)).toBeFocused();
    await expect(page.getByRole("columnheader")).toHaveText(["Name", "Managed by", "API tokens"]);
    await expect(page.getByRole("row")).toHaveText([
      /^Name/,
      "AnonymousanonymousNoneNone",
      "Robotrobotstaff3",
    ]);
    await expect(search(page)).toHaveAttribute("placeholder", "Name or display name");
    await search(page).fill("ROB");
    await expect(rows(page)).toHaveText(["Robot"]);
    expect(api.directory.filters.at(-1)).toBe('(name co "ROB" or displayname co "ROB")');
    await rows(page).click();
    await expect(page).toHaveURL(PATH);
    await expect(heading(page)).toHaveText("Robot");
    await expect(page.getByRole("banner")).toContainText("Service accounts / Robot");
    await page.goBack();
    await expect(search(page)).toHaveValue("ROB");
    await expect(rows(page)).toHaveText(["Robot"]);
  });

  test("only searches and shows what the user can read", async ({ page, api }) => {
    api.directory.readable = ["class", "name", "spn", "uuid"];
    await page.goto("/ui/service-accounts");
    await expect(page.getByRole("columnheader")).toHaveText(["Name"]);
    await expect(rows(page)).toHaveText(["anonymous", "robot"]);
    await expect(search(page)).toHaveAttribute("placeholder", "Name");
    await search(page).fill("rob");
    await expect(rows(page)).toHaveText(["robot"]);
    expect(api.directory.filters.at(-1)).toBe('(name co "rob")');
  });

  test("what the user can't do", async ({ page, api }) => {
    asManager(api);
    await page.goto("/ui/service-accounts");
    await expect(rows(page)).toHaveCount(2);
    await expect(button(page, "New service account")).toHaveCount(0);
    await expect(link(page, "People")).toHaveCount(0);

    // Nobody can see one yet.
    api.directory.administration.service_account = { view: false, create: true };
    api.directory.entries = [];
    await page.reload();
    await expect(link(page, "Service accounts")).toBeVisible();
    await expect(main(page)).toContainText("No service accounts yet");
    await expect(button(page, "New service account")).toBeVisible();

    api.directory.administration.service_account = { view: false, create: false };
    await page.reload();
    await expect(main(page)).toContainText("You can't view service accounts");
    await expect(link(page, "Service accounts")).toHaveCount(0);
  });

  test("no list", async ({ page, api }) => {
    api.directory.list = json("resourcelimit", 400);
    await page.goto("/ui/service-accounts");
    await expect(main(page)).toContainText("Too many service accounts to list");
    api.directory.list = json("databaseerror", 500);
    await page.reload();
    await expect(alert(page)).toContainText("Couldn't load service accounts");
    api.directory.list = null;
    await button(page, "Try again").click();
    await expect(rows(page)).toHaveCount(2);
  });
});

test.describe("create", () => {
  const open = async (page: Page) => {
    await page.goto("/ui/service-accounts");
    await button(page, "New service account").click();
    await expect(dialog(page, "New service account")).toBeVisible();
  };

  test("a service account", async ({ page, api }) => {
    await open(page);
    await expect(dialog(page)).toContainText("An account for software, not for a person.");
    await expect(field(page, "Name")).toHaveAccessibleDescription("Lowercase, with no spaces.");
    await expect(field(page, "Managed by")).toHaveAccessibleDescription(
      "The person or group that can create tokens for this account and set when it's valid.",
    );
    await button(page, "Create").click();
    await expect(alert(page)).toHaveText([
      "Enter a display name.",
      /^Use lowercase letters/,
      "Enter who manages this account. Without one, nobody can create tokens for it.",
    ]);
    await expect(field(page, "Display name")).toBeFocused();
    await field(page, "Display name").fill("Build server");
    await field(page, "Name").fill("robot");
    await button(page, "Create").click();
    await expect(alert(page)).toHaveText(/^Enter who manages this account\./);
    await expect(field(page, "Managed by")).toBeFocused();
    expect(api.directory.changes).toEqual([]);

    await field(page, "Managed by").fill("nobody");
    await button(page, "Create").click();
    await expect(alert(page)).toHaveText("That name is already in use.");
    await expect(field(page, "Name")).toBeFocused();
    await field(page, "Name").fill("builder");
    await button(page, "Create").click();
    await expect(alert(page)).toHaveText(
      "No person, group or service account has this name. Check it, then try again.",
    );
    await expect(field(page, "Managed by")).toBeFocused();
    await expect(field(page, "Display name")).toHaveValue("Build server");

    // People, groups and service accounts can all manage one.
    for (const [text, option] of [
      ["jones", "Carol Jones carol"],
      ["rob", "Robot robot"],
      ["sta", "staff Group"],
    ] as const) {
      await field(page, "Managed by").fill(text);
      await expect(page.getByRole("option", { name: option })).toBeVisible();
    }
    await page.getByRole("option", { name: "staff Group" }).click();
    await expect(field(page, "Managed by")).toHaveValue("staff");
    await button(page, "Create").click();

    await expect(heading(page)).toHaveText("Build server");
    await expect(toast(page, "Created")).toBeVisible();
    expect(api.directory.changes.at(-1)).toEqual([
      "POST",
      "/scim/v1/ServiceAccount",
      { displayname: "Build server", name: "builder", entry_managed_by: "staff" },
    ]);
    // Software can't use the account before it has one.
    await expect(page.getByRole("tab", { name: "API tokens" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    await expect(main(page)).toContainText("No tokens yet.");
    await expect(button(page, "Create token")).toBeVisible();
  });

  for (const [name, answer, text] of [
    ["refused", json("accessdenied", 403), "You don't have permission to create service accounts."],
    [
      "no answer",
      unreachable,
      "The server didn't confirm whether Build server was created. Check the list before you try again.",
    ],
  ] as const) {
    test(name, async ({ page, api }) => {
      await open(page);
      await field(page, "Display name").fill("Build server");
      await field(page, "Name").fill("builder");
      await field(page, "Managed by").fill("staff");
      api.directory.answers.push(answer);
      await button(page, "Create").click();
      await expect(alert(page)).toHaveText(text);
      await expect(field(page, "Managed by")).toHaveValue("staff");
      expect(api.directory.changes).toHaveLength(1);
    });
  }

  test("without seeing groups", async ({ page, api }) => {
    api.directory.administration.group = { view: false, create: false };
    await open(page);
    await expect(field(page, "Managed by")).toHaveAccessibleDescription(
      /when it's valid\. You can't see groups, so enter the exact name\.$/,
    );
  });
});

test.describe("details", () => {
  test("of an administrator", async ({ page, api }) => {
    asAdministrator(api);
    await page.goto(PATH);
    await expect(main(page)).toContainText("robot@example.com");
    await expect(details(page)).toHaveText(["Robot", "robot", "staff", "None", ROBOT.id]);
    // The user can't see when it's valid.
    await expect(main(page)).not.toContainText("Active");

    await button(page, "Edit").click();
    await expect(field(page, "Display name")).toBeFocused();
    await expect(field(page, "Name")).toHaveAccessibleDescription(
      "Applications that use this name can stop recognising the account if you change it.",
    );
    await expect(field(page, "Valid until")).toHaveCount(0);
    await field(page, "Managed by").fill(" ");
    await button(page, "Save").click();
    await expect(alert(page)).toHaveText(
      "Enter who manages this account. Without one, nobody can create tokens for it.",
    );
    await expect(field(page, "Managed by")).toBeFocused();
    expect(api.directory.changes).toEqual([]);

    await field(page, "Managed by").fill("nobody");
    await button(page, "Save").click();
    await expect(alert(page)).toHaveText(/^No person, group or service account has this name\./);
    await field(page, "Managed by").fill("carol");
    await field(page, "Name").fill("helper");
    await button(page, "Add an address").click();
    await field(page, "Email address 1").fill("helper@example.com");
    await button(page, "Save").click();
    await expect(toast(page, "Saved")).toBeVisible();
    expect(api.directory.changes.at(-1)).toEqual([
      "PUT",
      "/scim/v1/Entry",
      {
        id: ROBOT.id,
        extAccessCheck: true,
        name: "helper",
        entry_managed_by: "carol",
        mail: [{ value: "helper@example.com", primary: true }],
      },
    ]);
    await link(page, "Carol Jones").click();
    await expect(page).toHaveURL(`/ui/people/${CAROL.id}`);
  });

  test("of whoever manages the account", async ({ page, api }) => {
    asManager(api);
    await page.goto(PATH);
    await expect(details(page)).toHaveText([
      "Robot",
      "robot",
      "staff",
      "None",
      "No start date",
      "No end date",
      ROBOT.id,
    ]);
    await expect(main(page)).toContainText("Active");
    await expect(button(page, "Delete")).toHaveCount(0);

    await button(page, "Edit").click();
    // The others stay as they are.
    await expect(details(page)).toHaveText(["robot", "staff", "None"]);
    await expect(field(page, "Display name")).toBeFocused();
    await expect(field(page, "Valid until")).toHaveAccessibleDescription(
      "In your time zone. Leave empty for no end date. Afterwards its tokens stop working.",
    );
    await field(page, "Valid from").fill("2089-01-01T10:00");
    await field(page, "Valid until").fill("2089-06-01T10:00");
    await button(page, "Save").click();
    await expect(toast(page, "Saved")).toBeVisible();
    expect(api.directory.changes).toEqual([
      [
        "PUT",
        "/scim/v1/Entry",
        {
          id: ROBOT.id,
          extAccessCheck: true,
          account_valid_from: "2089-01-01T09:00:00.000Z",
          account_expire: "2089-06-01T08:00:00.000Z",
        },
      ],
    ]);
    await expect(main(page)).toContainText("Starts Jan 1, 2089");

    await button(page, "Edit").click();
    await field(page, "Valid from").fill("");
    await button(page, "Save").click();
    await expect(main(page)).toContainText("Ends Jun 1, 2089");
    await button(page, "Edit").click();
    await field(page, "Valid until").fill("2020-06-01T10:00");
    await button(page, "Save").click();
    await expect(main(page)).toContainText("Expired");
  });

  test("a manager that the user can't see", async ({ page, api }) => {
    api.directory.list = json({ schemas: [], totalResults: 0, resources: [] });
    await page.goto(PATH);
    await expect(details(page).nth(2)).toHaveText("staff@example.com");
    await expect(main(page).getByRole("link")).toHaveCount(0);
  });

  test("of an account that came with the server", async ({ page, api }) => {
    asAdministrator(api);
    await page.goto(`/ui/service-accounts/${ANONYMOUS.id}`);
    await expect(main(page)).toContainText(
      "This account is part of the server and stands for people who haven't signed in. Its name can't change, and it can't be deleted.",
    );
    await expect(button(page, "Delete")).toHaveCount(0);
    await button(page, "Edit").click();
    await expect(page.getByRole("textbox")).toHaveCount(0);
    await button(page, "Add an address").click();
    await field(page, "Email address 1").fill("team@example.com");
    await button(page, "Save").click();
    await expect(toast(page, "Saved")).toBeVisible();
    expect(api.directory.changes.at(-1)?.[2]).toEqual({
      id: ANONYMOUS.id,
      extAccessCheck: true,
      mail: [{ value: "team@example.com", primary: true }],
    });

    // This is known before editing is unlocked.
    api.lock();
    await page.reload();
    await expect(button(page, "Edit")).toBeVisible();
    await expect(button(page, "Delete")).toHaveCount(0);
  });

  test("of an administrator's account that came with the server", async ({ page, api }) => {
    const administrator = serviceAccount(24, "idm_admin", "IDM Administrator", {
      class: ANONYMOUS.class,
    });
    api.directory.entries.push(administrator);
    await page.goto(`/ui/service-accounts/${administrator.id}`);
    await expect(main(page)).toContainText(
      "This account is part of the server. Its name can't change, and it can't be deleted.",
    );
  });

  test("of such an account, for whoever manages it", async ({ page, api }) => {
    asManager(api);
    await page.goto(`/ui/service-accounts/${ANONYMOUS.id}`);
    await button(page, "Edit").click();
    await expect(field(page, "Valid from")).toBeFocused();
    await expect(field(page, "Display name")).toHaveCount(0);
    await tab(page, "API tokens");
    await expect(button(page, "Create token")).toBeVisible();
  });

  test("not a service account", async ({ page }) => {
    for (const id of [STAFF.id, "robot", "x%2Fy"]) {
      await page.goto(`/ui/service-accounts/${id}`);
      await expect(heading(page)).toHaveText("Service account not found");
    }
    await expect(main(page)).toContainText(
      "It may have been deleted, or you may not have permission to see it.",
    );
    await link(page, "Go to service accounts").click();
    await expect(heading(page)).toHaveText("Service accounts");
  });

  test("delete", async ({ page, api }) => {
    await page.goto(PATH);
    await button(page, "Delete").click();
    const deleting = dialog(page, "Delete Robot?");
    await expect(deleting).toContainText(
      "Its API tokens stop working. Somebody with access to the recycle bin can restore the account within 7 days.",
    );
    await deleting.getByRole("button", { name: "Delete" }).click();
    await expect(heading(page)).toHaveText("Service accounts");
    await expect(rows(page)).toHaveText(["Anonymous"]);
    expect(api.directory.changes).toEqual([["DELETE", `/scim/v1/Entry/${ROBOT.id}`, null]]);
    await page.goBack();
    await expect(heading(page)).toHaveText("Service account not found");
  });
});

test.describe("API tokens", () => {
  test("list", async ({ page, api }) => {
    await page.goto(PATH);
    const panel = await tab(page, "API tokens");
    await expect(panel).toContainText("Software uses one to sign in as this account.");
    await expect(tokens(page)).toHaveText([
      "DeployCan make changes, created March 1, 2024 at 11:00 AMEnds Feb 1, 2090Revoke",
      "BackupRead only, created January 2, 2024 at 11:00 AM, never expiresRevoke",
      "Old scriptRead only, created January 2, 2019 at 11:00 AMExpiredRevoke",
    ]);

    // The tab stays the same, and is not in the address.
    await page.reload();
    await expect(tokens(page)).toHaveCount(3);
    await link(page, "Service accounts").first().click();
    await expect(heading(page)).toHaveText("Service accounts");
    await page.goBack();
    await expect(tokens(page)).toHaveCount(3);
    await expect(page).toHaveURL(PATH);

    api.directory.readable = api.directory.readable.filter((name) => name !== "api_token_session");
    await page.reload();
    await expect(panel).toContainText("You don't have permission to see this.");
  });

  test.describe("create", () => {
    const open = async (page: Page) => {
      await page.goto(PATH);
      await tab(page, "API tokens");
      await button(page, "Create token").click();
      await expect(dialog(page, "Create an API token")).toBeVisible();
    };

    test("is shown once", async ({ page, api, context }) => {
      await context.grantPermissions(["clipboard-read", "clipboard-write"]);
      await open(page);
      await expect(dialog(page)).toContainText("It can do what the groups of Robot allow.");
      await expect(field(page, "Label")).toBeFocused();
      for (const [name, hint] of [
        ["Label", "What uses the token, so that you know which one to revoke."],
        ["Access", "Read only is enough for software that only looks things up."],
        ["Length", "Choose short only for software that can't take a long token."],
      ] as const) {
        await expect(field(page, name)).toHaveAccessibleDescription(hint);
      }
      for (const [name, selected] of [
        ["Access", "Read only"],
        ["Expires", "In 90 days"],
        ["Length", "Standard"],
      ] as const) {
        await expect(field(page, name).getByRole("option", { selected: true })).toHaveText(
          selected,
        );
      }
      await field(page, "Label").fill(" ");
      await button(page, "Create").click();
      await expect(alert(page)).toHaveText("Enter a label.");
      await expect(field(page, "Label")).toBeFocused();
      expect(api.directory.changes).toEqual([]);

      await field(page, "Label").fill(" Monitoring ");
      await field(page, "Access").selectOption("Can make changes");
      await button(page, "Create").click();
      const result = dialog(page, "Your new token");
      await expect(result).toContainText(
        "Put it in the settings of the software that uses it. It won't be shown again.",
      );
      await expect(result).not.toContainText("within five minutes");
      await expect(result.getByText(TOKEN, { exact: true })).toBeVisible();
      await expect(result).toBeFocused();
      await button(page, "Copy token").click();
      await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(TOKEN);
      await button(page, "Done").click();
      await expect(dialog(page)).toHaveCount(0);
      await expect(button(page, "Create token")).toBeFocused();
      await expect(tokens(page).first()).toHaveText(
        /^MonitoringCan make changes, created .*Revoke$/,
      );
      expect(api.directory.changes).toHaveLength(1);
      expect(api.directory.changes[0]?.[2]).toMatchObject({
        label: "Monitoring",
        read_write: true,
        compact: false,
      });
      // It is nowhere on the page, or in what the browser keeps.
      expect(await page.content()).not.toContain(TOKEN);
      expect(
        await page.evaluate(() =>
          JSON.stringify([
            history.state,
            Object.entries(localStorage),
            Object.entries(sessionStorage),
          ]),
        ),
      ).not.toContain(TOKEN);
    });

    test("when it expires", async ({ page, api }) => {
      // A whole second, as the server gets.
      const now = Math.floor(Date.now() / 1000);
      await page.clock.setFixedTime(now * 1000);
      await open(page);
      for (const [option, days] of [
        [null, 90],
        ["In 30 days", 30],
        ["In 90 days", 90],
        ["In 1 year", 365],
        ["Never", null],
      ] as const) {
        await field(page, "Label").fill("Monitoring");
        if (option) {
          await field(page, "Expires").selectOption(option);
        }
        await expect(field(page, "Time")).toHaveCount(0);
        await button(page, "Create").click();
        await button(page, "Done").click();
        expect(api.directory.changes.at(-1)).toEqual([
          "POST",
          API,
          {
            label: "Monitoring",
            expiry: days && now + days * 24 * 60 * 60,
            read_write: false,
            compact: false,
          },
        ]);
        await button(page, "Create token").click();
      }
      expect(api.directory.changes).toHaveLength(5);

      await field(page, "Label").fill("Report");
      await field(page, "Expires").selectOption("At a chosen time");
      await expect(field(page, "Time")).toHaveAccessibleDescription("In your time zone.");
      await button(page, "Create").click();
      await expect(alert(page)).toHaveText("Choose a time.");
      await expect(field(page, "Time")).toBeFocused();
      await field(page, "Time").fill("2020-06-01T10:00");
      await button(page, "Create").click();
      await expect(alert(page)).toHaveText("Choose a time in the future.");
      expect(api.directory.changes).toHaveLength(5);
      await field(page, "Time").fill("2089-06-01T10:00");
      await button(page, "Create").click();
      await button(page, "Done").click();
      expect(api.directory.changes.at(-1)?.[2]).toMatchObject({
        expiry: Date.parse("2089-06-01T08:00:00Z") / 1000,
      });
      await expect(tokens(page).filter({ hasText: "Report" })).toContainText("Ends Jun 1, 2089");
    });

    test("a short one", async ({ page, api }) => {
      await open(page);
      await field(page, "Label").fill("Printer");
      await field(page, "Length").selectOption("Short: up to 128 characters");
      await button(page, "Create").click();
      await expect(dialog(page, "Your new token")).toContainText(
        "It won't be shown again. Every server accepts it within five minutes.",
      );
      await expect(dialog(page).getByText(SHORT_TOKEN, { exact: true })).toBeVisible();
      expect(api.directory.changes.at(-1)?.[2]).toMatchObject({ compact: true });
    });

    test("no answer", async ({ page, api }) => {
      await open(page);
      await field(page, "Label").fill("Monitoring");
      api.directory.answers.push(unreachable);
      await button(page, "Create").click();
      const unconfirmed =
        "The server didn't confirm whether the token was created. Check the list before you try again. If it's there, revoke it, because nobody has seen it.";
      await expect(alert(page)).toHaveText(unconfirmed);
      await expect(field(page, "Label")).toHaveValue("Monitoring");
      expect(api.directory.changes).toHaveLength(1);

      // The first one can still exist.
      api.directory.answers.push(json("accessdenied", 403));
      await button(page, "Create").click();
      await expect(alert(page)).toHaveText([
        "You don't have permission to create tokens for Robot. Nothing was created.",
        unconfirmed,
      ]);
      api.lock();
      await page.evaluate(returnToPage);
      await expect(dialog(page)).toContainText("Editing has locked again.");
      await expect(alert(page)).toHaveText(unconfirmed);
    });

    test("an answer without a token", async ({ page, api }) => {
      await open(page);
      await field(page, "Label").fill("Monitoring");
      api.directory.answers.push(json(""));
      await button(page, "Create").click();
      await expect(alert(page)).toHaveText([
        /operation ID/,
        /^The server didn't confirm whether the token was created\./,
      ]);
    });

    test("no way to leave before the answer", async ({ page, api }) => {
      await page.goto("/ui/service-accounts");
      await link(page, "Robot").click();
      await tab(page, "API tokens");
      await button(page, "Create token").click();
      await field(page, "Label").fill("Monitoring");
      const answered = Promise.withResolvers<void>();
      api.directory.answers.push(async (route) => {
        await answered.promise;
        await json(TOKEN)(route);
      });
      await button(page, "Create").click();
      await expect(button(page, "Cancel")).toBeDisabled();
      await page.evaluate(() => history.back());
      await page.keyboard.press("Escape");
      answered.resolve();
      await expect(dialog(page, "Your new token")).toContainText(TOKEN);
      await expect(page).toHaveURL(PATH);
      await button(page, "Done").click();
      await page.goBack();
      await expect(heading(page)).toHaveText("Service accounts");
    });

    test("refused", async ({ page, api }) => {
      await open(page);
      await field(page, "Label").fill("Monitoring");
      api.directory.answers.push(json("accessdenied", 403));
      await button(page, "Create").click();
      await expect(alert(page)).toHaveText(
        "You don't have permission to create tokens for Robot. Nothing was created.",
      );
      await button(page, "Create").click();
      await expect(dialog(page, "Your new token")).toBeVisible();
    });

    test("after editing has locked again", async ({ page, api }) => {
      await open(page);
      await field(page, "Label").fill("Monitoring");
      api.lock();
      await button(page, "Create").click();
      await expect(dialog(page)).toContainText("Editing has locked again. Unlock, then try again.");
      await expect(alert(page)).toHaveCount(0);
      await button(page, "Create").click();
      await unlock(page);
      // The user has to confirm it again.
      expect(api.directory.changes).toHaveLength(1);
      await expect(field(page, "Label")).toHaveValue("Monitoring");
      await button(page, "Create").click();
      await expect(dialog(page, "Your new token")).toBeVisible();
    });

    test("with the keyboard, after unlocking", async ({ page, api }) => {
      api.lock();
      await page.goto(PATH);
      await page.getByRole("tab", { name: "Details" }).focus();
      await page.keyboard.press("ArrowRight");
      await page.keyboard.press("Enter");
      await button(page, "Create token").press("Enter");
      await unlock(page);
      await expect(field(page, "Label")).toBeFocused();
      expect(api.directory.changes).toEqual([]);
      await page.keyboard.type("Monitoring");
      await page.keyboard.press("Enter");
      // Holding Enter must not close it.
      await expect(dialog(page, "Your new token")).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(dialog(page, "Your new token")).toBeVisible();
      await page.keyboard.press("Tab");
      await expect(button(page, "Copy token")).toBeFocused();
      await page.keyboard.press("Tab");
      await page.keyboard.press("Enter");
      await expect(dialog(page)).toHaveCount(0);
      await expect(button(page, "Create token")).toBeFocused();
      expect(api.directory.changes).toHaveLength(1);
    });
  });

  test("who can create them", async ({ page, api }) => {
    asAdministrator(api);
    api.lock();
    await page.goto(PATH);
    const panel = await tab(page, "API tokens");
    // The server only says so once editing is unlocked.
    await expect(button(page, "Create token")).toBeVisible();
    await expect(panel).not.toContainText("You can't create tokens");
    await button(page, "Create token").click();
    await unlock(page);
    await expect(panel).toContainText(
      "You can't create tokens for this account, but staff can. You can change who manages it in the details.",
    );
    await expect(dialog(page)).toHaveCount(0);
    await expect(button(page, "Create token")).toHaveCount(0);
    await expect(button(page, "Revoke Deploy")).toBeVisible();

    api.directory.changeable = [];
    api.directory.removable = [];
    await page.reload();
    await expect(panel).toContainText("You can't create tokens for this account, but staff can.");
    await expect(panel).not.toContainText("You can change who manages it");
    await expect(panel.getByRole("button")).toHaveCount(0);
    await expect(tokens(page)).toHaveCount(3);
  });

  test("an account without a manager", async ({ page, api }) => {
    asAdministrator(api);
    // The client doesn't create these, but the command line tool can.
    const alone = serviceAccount(23, "alone", "Alone");
    api.directory.entries.push(alone);
    await page.goto(`/ui/service-accounts/${alone.id}`);
    await expect(await tab(page, "API tokens")).toContainText(
      "You can't create tokens for this account. Whoever manages it can, but nobody does. You can change who manages it in the details.",
    );
    await expect(button(page, "Create token")).toHaveCount(0);
  });

  test("revoke", async ({ page, api }) => {
    await page.goto(PATH);
    await tab(page, "API tokens");
    await button(page, "Revoke Deploy").click();
    const revoking = dialog(page, "Revoke Deploy?");
    await expect(revoking).toContainText(
      "Software that uses this token can no longer sign in. This can't be undone.",
    );
    // Holding Enter must not confirm it.
    await expect(button(page, "Cancel")).toBeFocused();
    await button(page, "Cancel").click();
    await expect(button(page, "Revoke Deploy")).toBeFocused();
    expect(api.directory.changes).toEqual([]);

    await button(page, "Revoke Deploy").click();
    api.directory.answers.push(json("accessdenied", 403));
    await button(page, "Revoke").click();
    await expect(alert(page)).toHaveText(
      "You don't have permission to revoke tokens of Robot. Nothing was changed.",
    );
    await button(page, "Revoke").click();
    await expect(toast(page, "Token revoked")).toBeVisible();
    await expect(tokens(page)).toHaveText([/^Backup/, /^Old script/]);
    // The button that had the focus is gone.
    await expect(page.getByRole("heading", { name: "API tokens" })).toBeFocused();
    expect(api.directory.changes.at(-1)).toEqual(["DELETE", `${API}/${DEPLOY.id}`, null]);

    await button(page, "Revoke Old script").click();
    await expect(dialog(page)).toContainText(
      "It has already expired, so this only removes it from the list.",
    );
    await expect(dialog(page)).not.toContainText("can no longer sign in");
    await button(page, "Revoke").click();
    await expect(tokens(page)).toHaveText([/^Backup/]);
    expect(api.directory.changes.at(-1)).toEqual(["DELETE", `${API}/${OLD_SCRIPT.id}`, null]);

    // Somebody else was faster.
    await button(page, "Revoke Backup").click();
    change(api, ROBOT.id, { api_token_session: [] });
    await button(page, "Revoke").click();
    await expect(alert(page)).toBeVisible();
    await button(page, "Cancel").click();
    await expect(main(page)).toContainText("No tokens yet.");
    expect(api.directory.changes.at(-1)?.[1]).toBe(`${API}/${BACKUP.id}`);
  });

  test("revoke a new token", async ({ page, api }) => {
    const minutesAgo = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
    change(api, ROBOT.id, {
      api_token_session: [
        { ...BACKUP, label: "New", issuedAt: minutesAgo(3) },
        { ...DEPLOY, label: "Older", issuedAt: minutesAgo(7) },
      ],
    });
    await page.goto(PATH);
    await tab(page, "API tokens");
    await button(page, "Revoke New").click();
    await expect(dialog(page)).toContainText(
      "Software that uses this token can no longer sign in, at the latest five minutes after the token was created. This can't be undone.",
    );
    await button(page, "Cancel").click();
    await button(page, "Revoke Older").click();
    await expect(dialog(page)).toContainText(
      "Software that uses this token can no longer sign in. This can't be undone.",
    );
  });
});

test.describe("groups", () => {
  test("add and remove", async ({ page, api }) => {
    await page.goto(PATH);
    const panel = await tab(page, "Groups");
    await expect(panel).toContainText(
      "Groups that Robot was added to directly. They decide what it can do.",
    );
    await expect(panel).toContainText("Not in any groups.");
    await button(page, "Add to group").click();
    await field(page, "Group").fill(ADMINS.name);
    await button(page, "Add").click();
    await expect(toast(page, "Added")).toBeVisible();
    await expect(panel.getByRole("listitem")).toHaveText([
      `${ADMINS.name}Builtin people administratorsRemove`,
    ]);
    expect(api.directory.changes.at(-1)).toEqual([
      "POST",
      `/v1/group/${ADMINS.id}/_attr/member`,
      [ROBOT.id],
    ]);
    await button(page, `Remove ${ADMINS.name}`).click();
    await expect(dialog(page, `Remove Robot from ${ADMINS.name}?`)).toContainText(
      "It loses any access this group gives it. You can add it again later.",
    );
    await button(page, "Remove").click();
    await expect(toast(page, "Removed")).toBeVisible();
    await expect(panel.getByRole("listitem")).toHaveCount(0);
    expect(api.directory.changes.at(-1)).toEqual([
      "DELETE",
      `/v1/group/${ADMINS.id}/_attr/member`,
      [ROBOT.id],
    ]);
  });

  test("that the user can't see", async ({ page, api }) => {
    asManager(api);
    change(api, STAFF.id, { member: [ROBOT.id] });
    await page.goto(PATH);
    const panel = await tab(page, "Groups");
    await expect(panel).toContainText(
      "They decide what it can do. You don't have permission to change them.",
    );
    await expect(panel.getByRole("listitem")).toHaveText(["staff@example.com"]);
    await expect(panel.getByRole("button")).toHaveCount(0);

    api.directory.readable = api.directory.readable.filter((name) => name !== "directmemberof");
    await page.reload();
    await expect(panel).toContainText("You don't have permission to see this account's groups.");
  });
});

test("links from a group", async ({ page, api }) => {
  change(api, STAFF.id, { member: [ROBOT.id], entry_managed_by: ROBOT.id });
  for (const from of [details(page), main(page).getByRole("listitem")]) {
    await page.goto(`/ui/groups/${STAFF.id}`);
    await from.getByRole("link", { name: "Robot" }).click();
    await expect(page).toHaveURL(PATH);
    await expect(heading(page)).toHaveText("Robot");
  }
});

for (const theme of ["light", "dark"] as const) {
  test.describe(`accessibility in the ${theme} theme`, () => {
    test.use({ colorScheme: theme });

    test("list", async ({ page }) => {
      await page.goto("/ui/service-accounts");
      await expect(rows(page)).toHaveCount(2);
      await checkAccessibility(page);
      await button(page, "New service account").click();
      await button(page, "Create").click();
      await expect(alert(page)).toHaveCount(3);
      await checkAccessibility(page);
      await field(page, "Managed by").fill("sta");
      await expect(page.getByRole("option")).toHaveCount(1);
      await checkAccessibility(page, { hasSuggestions: true });
    });

    test("service account", async ({ page }) => {
      await page.goto(PATH);
      await expect(link(page, "staff")).toBeVisible();
      await checkAccessibility(page);
      for (const [name, action] of [
        ["API tokens", "Create token"],
        ["API tokens", "Revoke Deploy"],
        ["Groups", "Add to group"],
      ] as const) {
        await tab(page, name);
        await checkAccessibility(page);
        await button(page, action).click();
        await checkAccessibility(page);
        await page.keyboard.press("Escape");
        await expect(dialog(page)).toHaveCount(0);
      }
      await tab(page, "Details");
      await button(page, "Edit").click();
      await checkAccessibility(page);
    });

    test("new token on a narrow screen", async ({ page }) => {
      await page.setViewportSize(NARROW);
      await page.goto(PATH);
      await tab(page, "API tokens");
      await button(page, "Create token").click();
      await field(page, "Expires").selectOption("At a chosen time");
      await button(page, "Create").click();
      await expect(alert(page)).toHaveCount(2);
      await checkAccessibility(page);
      await field(page, "Label").fill("a-very-long-label-without-any-spaces".repeat(4));
      await field(page, "Expires").selectOption("Never");
      await button(page, "Create").click();
      await expect(dialog(page, "Your new token")).toBeVisible();
      await checkAccessibility(page);
      await button(page, "Done").click();
      await expect(tokens(page)).toHaveCount(4);
      await checkAccessibility(page);
    });

    test("an account that somebody else manages", async ({ page, api }) => {
      asAdministrator(api);
      await page.goto(`/ui/service-accounts/${ANONYMOUS.id}`);
      await expect(main(page)).toContainText("This account is part of the server");
      await checkAccessibility(page);
      await page.goto(PATH);
      await expect(await tab(page, "API tokens")).toContainText("but staff can.");
      await checkAccessibility(page);
    });
  });
}
