import type { Page } from "@playwright/test";
import type { AllowedDomainsBlock, AllowedDomainsReview } from "../../src/api/scimOutbound.ts";
import {
  ALICE,
  CODE,
  type MockApi,
  PASSWORD,
  expect,
  json,
  returnToPage,
  test as base,
  unreachable,
} from "./api.ts";
import { checkAccessibility } from "./accessibility.ts";
import { CAROL, DAVE, EVERYBODY, STAFF, group, person } from "./directory.ts";
import {
  HEALTHY,
  MANAGED,
  type MockDestination,
  NEW,
  OTHER_SERVER,
  PLAIN,
  THIS_SERVER,
  destination,
  rule,
  secondsAgo,
} from "./provisioning.ts";

const STAFF_RULE = "66666666-0000-4000-8000-000000000001";
const OLD_RULE = "66666666-0000-4000-8000-000000000002";
const HELPDESK = group(14, "helpdesk", { member: [DAVE.id] });

/** Everything about it works. */
const CHAT = destination(11, "Chat", {
  rules: { [STAFF_RULE]: rule({ name: "Everybody", sources: [{ Group: EVERYBODY.id }] }) },
});
type DomainImpact = AllowedDomainsReview["assignments"][number];

const MAIL = destination(12, "Mail", {
  policy: MANAGED,
  rules: {
    [STAFF_RULE]: rule({
      name: "Staff",
      sources: [{ Group: STAFF.id }, { Person: CAROL.id }],
      primary: { Template: "{name}@example.com" },
      aliases: {
        "77777777-0000-4000-8000-000000000001": {
          value: { Template: "help.{name}@example.org" },
          required: true,
          sources: [{ Group: HELPDESK.id }],
        },
      },
    }),
    [OLD_RULE]: rule({ name: "Interns", retired: true }),
  },
});
/** Only a look at everybody who gets an account is missing. */
const READY = destination(13, "Files", {
  ...NEW,
  configured: true,
  designation: { replica: THIS_SERVER, generation: STAFF_RULE },
  isActive: true,
  rules: { [STAFF_RULE]: rule({ name: "Staff", sources: [{ Group: STAFF.id }] }) },
});

/** The user can do everything with provisioning, and has unlocked editing. */
const test = base.extend<{ admin: void }>({
  admin: [
    async ({ api }, use) => {
      api.directory.administer();
      api.directory.entries.push(HELPDESK);
      api.directory.provisioning.administer(CHAT, MAIL, READY);
      api.unlock();
      await use();
    },
    { auto: true },
  ],
});

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const link = (page: Page, name: string) => page.getByRole("link", { name, exact: true });
const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const tab = (page: Page, name: string) => page.getByRole("tab", { name, exact: true });
const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const alert = (page: Page) => page.getByRole("alert");
const main = (page: Page) => page.getByRole("main");
const dialog = (page: Page, name?: string) => page.getByRole("dialog", name ? { name } : {});
const inDialog = (page: Page, name: string) =>
  dialog(page).getByRole("button", { name, exact: true });
const toast = (page: Page, text: string) =>
  page.getByRole("status").filter({ hasText: new RegExp(`^${text}$`) });

const pathOf = ({ destination: uuid }: MockDestination) => `/ui/provisioning/${uuid}`;
const RULE_PATH = `${pathOf(MAIL)}/rules/${STAFF_RULE}`;

async function openTab(page: Page, found: MockDestination, name: string) {
  await page.goto(pathOf(found));
  await tab(page, name).click();
  // The earlier tab is still there for a moment, with some of the same buttons.
  await expect(page.getByRole("tabpanel")).toHaveCount(1);
}

/** Something else happened to a destination, and the page finds out. */
async function reload(page: Page) {
  await page.evaluate(returnToPage);
}

/** These people wait for somebody, for no known reason. */
function holdPeople({ directory: { entries, provisioning } }: MockApi, count: number) {
  const people = Array.from({ length: count }, (_, number) =>
    person(1000 + number, `held${number}`, `Held ${number}`),
  );
  entries.push(...people);
  const mail = provisioning.get("Mail");
  mail.held = people.map((one) => ({ person: one.id, rule: STAFF_RULE, issues: [] }));
  mail.health!.held = count;
}

const commandsOf = ({ directory: { provisioning } }: MockApi) => provisioning.commands;

test.describe("list", () => {
  test("shows where accounts are sent, and what needs attention", async ({ page, api }) => {
    const { provisioning } = api.directory;
    provisioning.get("Mail").health = { ...HEALTHY(), held: 1 };
    await page.goto("/ui/");
    await link(page, "Provisioning").click();
    await expect(heading(page)).toHaveText("Provisioning");
    const rows = page.getByRole("row");
    await expect(rows.nth(1)).toContainText("Chathttps://chat.example.com/scim/v2On");
    await expect(rows.nth(2)).toContainText("Files");
    await expect(rows.nth(2)).toContainText("Off");
    await expect(rows.nth(3)).toContainText("Needs attention");
    await checkAccessibility(page);
    // The list has all of this, without a request for each destination.
    expect(provisioning.queries).toEqual([]);
    await page.getByRole("searchbox").fill("mail.example");
    await expect(rows).toHaveCount(2);
    await link(page, "Mail").click();
    await expect(heading(page)).toHaveText("Mail");
    await main(page).press("Tab");
    await link(page, "Provisioning").first().click();
    await expect(page).toHaveURL("/ui/provisioning");
  });

  test("shows the address before editing is unlocked", async ({ page, api }) => {
    api.lock();
    await page.goto("/ui/provisioning");
    await expect(button(page, "Unlock editing")).toBeVisible();
    await expect(page.getByRole("row").nth(1)).toContainText("https://chat.example.com/scim/v2");
    await link(page, "Chat").click();
    await expect(heading(page)).toHaveText("Chat");
    await tab(page, "Connection").click();
    await expect(main(page)).toContainText("Addresshttps://chat.example.com/scim/v2");
    expect(commandsOf(api)).toEqual([]);
  });

  test("isn't offered by a server without it", async ({ page, api }) => {
    api.directory.provisioning.administration = undefined;
    await page.goto("/ui/people");
    await expect(link(page, "People")).toBeVisible();
    await expect(link(page, "Provisioning")).toHaveCount(0);
    await page.goto("/ui/provisioning");
    await expect(page.getByText("You can't view destinations")).toBeVisible();
    await expect(button(page, "New destination")).toHaveCount(0);
    expect(api.directory.provisioning.queries).toEqual([]);
  });

  test("says that there are none, or that they can't be loaded", async ({ page, api }) => {
    const { provisioning } = api.directory;
    provisioning.destinations = [];
    await page.goto("/ui/provisioning");
    await expect(page.getByText("No destinations yet")).toBeVisible();
    provisioning.queryAnswers["list"] = json("internal", 500);
    await page.reload();
    await expect(page.getByText("Couldn't load destinations")).toBeVisible({ timeout: 15_000 });
    delete provisioning.queryAnswers["list"];
    await button(page, "Try again").click();
    await expect(page.getByText("No destinations yet")).toBeVisible();
  });
});

test.describe("new destination", () => {
  test("creates one that is turned off", async ({ page, api }) => {
    await page.goto("/ui/provisioning");
    await button(page, "New destination").click();
    await inDialog(page, "Create").click();
    await expect(alert(page)).toHaveText(["Enter a name.", "Enter the address."]);
    await field(page, "Name").fill("Tickets");
    await field(page, "SCIM address").fill("http://tickets.example.com/scim");
    await inDialog(page, "Create").click();
    await expect(alert(page)).toHaveText("Enter a full address, starting with https://.");
    await field(page, "SCIM address").fill("https://tickets.example.com/scim/v2/");
    await inDialog(page, "Create").click();
    await expect(heading(page)).toHaveText("Tickets");
    await expect(main(page)).toContainText("Nothing is sent to Tickets yet.");
    expect(commandsOf(api)).toEqual([
      {
        create: { name: "Tickets", endpoint: "https://tickets.example.com/scim/v2", policy: PLAIN },
      },
    ]);
  });

  test("asks for domains if addresses are managed here", async ({ page, api }) => {
    await page.goto("/ui/provisioning");
    await button(page, "New destination").click();
    await field(page, "Name").fill("Lists");
    await field(page, "SCIM address").fill("https://lists.example.com/scim/v2");
    await expect(field(page, "Allowed domains")).toHaveCount(0);
    await field(page, "Usernames there").selectOption("Email addresses");
    await field(page, "Extra addresses").selectOption("Managed here");
    await inDialog(page, "Create").click();
    await expect(alert(page)).toHaveText("Enter at least one domain.");
    await field(page, "Allowed domains").fill("example.com, example");
    await inDialog(page, "Create").click();
    await expect(alert(page)).toHaveText("Enter domains such as example.com.");
    await checkAccessibility(page);
    await field(page, "Allowed domains").fill("example.com, Example.org");
    await field(page, "Accounts for one person").selectOption("At most one in each domain");
    await inDialog(page, "Create").click();
    await expect(heading(page)).toHaveText("Lists");
    expect(commandsOf(api)).toEqual([
      { create: { name: "Lists", endpoint: "https://lists.example.com/scim/v2", policy: MANAGED } },
    ]);
  });

  test("says that it may exist if the answer is lost", async ({ page, api }) => {
    api.directory.provisioning.answers.push(unreachable);
    await page.goto("/ui/provisioning");
    await button(page, "New destination").click();
    await field(page, "Name").fill("Tickets");
    await field(page, "SCIM address").fill("https://tickets.example.com/scim/v2");
    await inDialog(page, "Create").click();
    await expect(alert(page)).toHaveText(
      "The server didn't confirm whether Tickets was created. Check the list before you try again.",
    );
    // Another try could create a second one, which nobody can remove.
    await expect(inDialog(page, "Create")).toHaveCount(0);
    await inDialog(page, "Close").click();
    expect(commandsOf(api)).toHaveLength(1);
  });
});

test("sets up a destination from the beginning", async ({ page, api }) => {
  const { provisioning } = api.directory;
  provisioning.administer(destination(14, "Wiki", NEW));
  await page.goto(pathOf(provisioning.get("Wiki")));
  const steps = main(page).getByRole("listitem");
  await expect(steps).toHaveCount(4);
  await expect(button(page, "Turn on")).toHaveCount(0);

  await button(page, "Add token").click();
  await field(page, "Access token").fill("synthetic-token");
  await inDialog(page, "Save").click();
  await expect(steps.nth(0)).toContainText("Done");

  await button(page, "Add rule").click();
  await field(page, "Name").fill("Staff");
  await expect(field(page, "Username in Wiki").getByRole("option")).toHaveText([
    "Same as here: alice",
    "With a domain: alice@example.com",
    "Own pattern",
  ]);
  await inDialog(page, "Create").click();
  await expect(heading(page)).toHaveText("Staff");
  await button(page, "Add").click();
  await field(page, "Name").fill("staff");
  await inDialog(page, "Add").click();
  await expect(link(page, "staff")).toBeVisible();

  await link(page, "Wiki").click();
  await expect(tab(page, "Rules")).toHaveAttribute("aria-selected", "true");
  await tab(page, "Overview").click();
  await button(page, "Use this server").click();
  // No other server can have sent anything before.
  await expect(dialog(page).getByRole("checkbox")).toHaveCount(0);
  await inDialog(page, "Use this server").click();
  await expect(steps.nth(2)).toContainText("Done");

  await button(page, "Turn on").click();
  await expect(dialog(page, "Turn on Wiki?")).toContainText("2 accounts are created");
  await expect(dialog(page).getByRole("listitem")).toHaveText([
    "Carol Jonescarol",
    "Dave Smithdave",
  ]);
  await checkAccessibility(page);
  const { revision, designation } = provisioning.get("Wiki");
  await inDialog(page, "Turn on").click();
  await expect(toast(page, "Turned on")).toBeVisible();
  await expect(main(page)).toContainText("Sending changesYes");
  expect(commandsOf(api).at(-1)).toEqual({
    enable: { revision, generation: designation?.generation },
  });
  expect(JSON.stringify(commandsOf(api)).match(/synthetic-token/g)).toHaveLength(1);
});

test.describe("turning on", () => {
  test("needs a look at everybody who gets an account", async ({ page, api }) => {
    const { provisioning } = api.directory;
    provisioning.queryAnswers["preview_enable"] = json({ enable_preview: null });
    await page.goto(pathOf(READY));
    await button(page, "Turn on").click();
    await expect(dialog(page)).toContainText("You can't see everybody who would get an account.");
    await expect(inDialog(page, "Turn on")).toHaveCount(0);
    await inDialog(page, "Close").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(commandsOf(api)).toEqual([]);
  });

  test("shows the list again if something changed meanwhile", async ({ page, api }) => {
    const { provisioning } = api.directory;
    await page.goto(pathOf(READY));
    await button(page, "Turn on").click();
    await expect(dialog(page).getByRole("listitem")).toHaveCount(2);
    const files = provisioning.get("Files");
    files.revision = OLD_RULE;
    files.rules[STAFF_RULE] = rule({ name: "Staff", sources: [{ Person: DAVE.id }] });
    await inDialog(page, "Turn on").click();
    await expect(dialog(page)).toContainText("The people changed since you opened this.");
    await expect(dialog(page).getByRole("listitem")).toHaveText(["Dave Smithdave"]);
    expect(files.enabled).toBe(false);
    await inDialog(page, "Turn on").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(files.enabled).toBe(true);
  });

  test("is not about another address or server", async ({ page, api }) => {
    const files = api.directory.provisioning.get("Files");
    await page.goto(pathOf(READY));
    await button(page, "Turn on").click();
    await expect(dialog(page).getByRole("listitem")).toHaveCount(2);
    // Another address needs its own access token and designation.
    Object.assign(files, {
      revision: OLD_RULE,
      endpoint: "https://elsewhere.example.com/scim/v2",
      designation: { replica: THIS_SERVER, generation: OLD_RULE },
    });
    await inDialog(page, "Turn on").click();
    await expect(dialog(page)).toContainText("Somebody changed this after you opened it.");
    await expect(inDialog(page, "Turn on")).toHaveCount(0);
    expect(files.enabled).toBe(false);
  });

  test("never shows people with rules from before", async ({ page, api }) => {
    const { provisioning } = api.directory;
    const files = provisioning.get("Files");
    await page.goto(pathOf(READY));
    await expect(button(page, "Turn on")).toBeVisible();
    // The page doesn't know about this yet.
    files.revision = OLD_RULE;
    files.rules[STAFF_RULE] = rule({
      name: "Staff",
      sources: [{ Person: DAVE.id }],
      primary: { Template: "staff-{name}" },
    });
    await button(page, "Turn on").click();
    await expect(dialog(page).getByRole("listitem")).toHaveText(["Dave Smithstaff-dave"]);
    await inDialog(page, "Turn on").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(commandsOf(api)).toMatchObject([{ enable: { revision: OLD_RULE } }]);
  });

  test("is possible without a rule, to suspend the accounts from before", async ({ page, api }) => {
    const files = api.directory.provisioning.get("Files");
    files.rules = { [OLD_RULE]: rule({ name: "Interns", sources: [] }) };
    await page.goto(pathOf(READY));
    await expect(main(page).getByRole("listitem")).toHaveCount(4);
    await expect(button(page, "Turn on")).toHaveCount(0);
    // Somebody can have turned an account back on in the application, which no number shows.
    files.health = structuredClone(MAIL.health);
    await reload(page);
    await button(page, "Turn on").click();
    await expect(dialog(page)).toContainText(
      "Accounts of people who no longer qualify are suspended.",
    );
    await inDialog(page, "Turn on").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(files.enabled).toBe(true);
  });
});

test.describe("overview", () => {
  const trouble: [string, (found: MockDestination) => void, string | RegExp, string | null][] = [
    [
      "a refused token",
      ({ health }) => {
        health!.failure = {
          reason: "credential_rejected",
          since: secondsAgo(4000),
          quarantined_until: null,
        };
      },
      /^Mail refuses the access tokenNothing has been sent since /,
      "Replace token",
    ],
    [
      "an application that can't be reached",
      ({ health }) => {
        const failure = { since: secondsAgo(4000), quarantined_until: secondsAgo(-600) };
        health!.failure = { reason: "unreachable", ...failure };
      },
      /^Can't reach MailNothing has been sent since .* The next try is on /,
      "See connection",
    ],
    [
      "addresses that can't be checked",
      ({ health }) => {
        const failure = { since: secondsAgo(4000), quarantined_until: null };
        health!.failure = { reason: "incomplete_addresses", ...failure };
      },
      /^Can't check the addresses in Mail/,
      "See connection",
    ],
    [
      "a silent server",
      (found) => {
        found.health!.seen_at = secondsAgo(7200);
        found.designation!.replica = OTHER_SERVER;
      },
      /^The server that sends changes is silentIt was last heard from on /,
      "See server",
    ],
    [
      "a stopped server",
      (found) => {
        found.isActive = false;
      },
      /^Nothing is sent to Mail/,
      "See server",
    ],
    [
      "no server",
      ({ health }) => {
        health!.drained = true;
      },
      /^No server sends changes to Mail/,
      "Use this server",
    ],
    [
      "somebody who still has access",
      (found) => {
        found.health!.suspension_due_since = secondsAgo(4000);
        found.overdue = [{ person: DAVE.id, rule: STAFF_RULE }];
      },
      /^Dave Smith still has access to MailTheir account should have been suspended on /,
      null,
    ],
  ];
  for (const [name, change, text, action] of trouble) {
    test(`says what helps with ${name}`, async ({ page, api }) => {
      change(api.directory.provisioning.get("Mail"));
      await page.goto(pathOf(MAIL));
      await expect(alert(page)).toHaveText(text);
      await expect(main(page).getByText("Needs attention").first()).toBeVisible();
      await (action
        ? expect(alert(page).getByRole("button")).toHaveText(action)
        : expect(alert(page).getByRole("button")).toHaveCount(0));
      await checkAccessibility(page);
    });
  }

  test("ignores old problems while it is paused, and sends what waits afterwards", async ({
    page,
    api,
  }) => {
    const mail = api.directory.provisioning.get("Mail");
    await page.goto(pathOf(MAIL));
    await button(page, "Pause").click();
    await inDialog(page, "Pause").click();
    await expect(main(page)).toContainText("Sending changesPaused");
    mail.health!.failure = { reason: "unreachable", since: 1, quarantined_until: null };
    mail.outstanding = 3;
    mail.overdue = [{ person: DAVE.id, rule: STAFF_RULE }];
    await reload(page);
    await expect(main(page)).toContainText("Waiting to be sent3 changes");
    await expect(alert(page)).toHaveCount(0);
    await button(page, "Resume").click();
    await expect(dialog(page)).toContainText(
      "The 3 changes that are waiting are sent right away. This suspends the account of Dave Smith, and any others of people who no longer qualify.",
    );
    const { revision } = mail;
    await inDialog(page, "Resume").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(commandsOf(api).at(-1)).toEqual({ resume: { revision } });
  });

  test("lists who needs attention, and checks them again", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    mail.held = [
      { person: DAVE.id, rule: STAFF_RULE, issues: ["LoginConflict"] },
      { person: null, rule: null, issues: [] },
    ];
    mail.health!.held = 2;
    await page.goto(pathOf(MAIL));
    const people = main(page).getByRole("listitem");
    await expect(people.nth(0)).toContainText(
      "Dave SmithRule Staff. Another rule or another account in Mail has the same username. Check your rules first, then that account.",
    );
    await expect(people.nth(1)).toContainText("Somebody who isn't here any more");
    await checkAccessibility(page);
    await button(page, "Update now for Dave Smith, rule Staff").click();
    await expect(toast(page, "Dave Smith was checked again")).toBeVisible();
    await expect(people).toHaveCount(1);
    expect(commandsOf(api)).toEqual([
      { retry: { revision: MAIL.revision, person: DAVE.id, rule: STAFF_RULE } },
    ]);
  });

  test("follows the reason, and names nobody's account from a later rule", async ({
    page,
    api,
  }) => {
    const mail = api.directory.provisioning.get("Mail");
    mail.held = [{ person: DAVE.id, rule: STAFF_RULE, issues: [], action: "PendingReinstatement" }];
    mail.health!.held = 1;
    await page.goto(pathOf(MAIL));
    await expect(main(page)).toContainText("Find out why first.");
    mail.held[0] = { person: DAVE.id, rule: STAFF_RULE, issues: ["DisputedLogin"], action: "Hold" };
    mail.health!.seen_at! += 60;
    await reload(page);
    await expect(main(page)).not.toContainText("Find out why first.");
    // The account can have a username from before the rule changed.
    mail.held = [{ person: DAVE.id, rule: STAFF_RULE, issues: [], action: "Suspend" }];
    mail.health!.held = 0;
    mail.rules[STAFF_RULE]!.sources = [];
    await reload(page);
    await button(page, "Check a person").click();
    await field(page, "Person").fill("dave");
    await inDialog(page, "Check").click();
    await expect(dialog(page).getByRole("listitem")).toContainText(/^Dave SmithRule Staff\./);
  });

  test("shows a few accounts one by one", async ({ page, api }) => {
    const { filters, provisioning } = api.directory;
    const mail = provisioning.get("Mail");
    holdPeople(api, 5);
    mail.held[0]!.failed = { refused: 409 };
    mail.held[1]!.failed = "unknown";
    mail.held[2]!.issues = ["MissingName", "MissingDisplayName"];
    mail.held[3]!.issues = null;
    await page.goto(pathOf(MAIL));
    await expect(page.getByRole("heading", { name: "Needs attention 5" })).toBeVisible();
    const rows = main(page).getByRole("listitem");
    await expect(rows).toHaveCount(5);
    for (const [index, text] of [
      "Mail refused the last change with status 409.",
      "It isn't certain whether Mail made the last change. Check the account there.",
      "They have no username. They have no display name.",
      "You can't see everything that this depends on, so the reason isn't shown.",
      "Mail didn't accept the account, or something there needs a check.",
    ].entries()) {
      await expect(rows.nth(index)).toHaveText(`Held ${index}Rule Staff. ${text}Update now`);
    }
    await expect(button(page, "Show more")).toHaveCount(0);
    await checkAccessibility(page);
    // One request has all the names, and the reasons came with the list.
    expect(filters.filter((filter) => filter.startsWith("uuid eq"))).toHaveLength(1);
    expect(new Set(provisioning.queries)).toEqual(new Set(["status", "details"]));
  });

  test("groups 500 accounts, and only loads the names that it shows", async ({ page, api }) => {
    const { filters, provisioning } = api.directory;
    const mail = provisioning.get("Mail");
    holdPeople(api, 500);
    for (const [index, held] of mail.held.entries()) {
      held.issues = index < 300 ? ["UnknownScope"] : index < 498 ? ["LoginConflict"] : [];
    }
    mail.held[0]!.issues = ["UnknownScope", "MissingName"];
    mail.held[499] = { person: null, rule: null, issues: [] };
    await page.goto(pathOf(MAIL));
    const groups = main(page).getByRole("listitem");
    await expect(groups).toHaveText([
      /^It isn't certain whether a rule covers them\..*Held 0, Held 1, Held 2 and 297 moreShow people$/,
      /^Another rule or another account.*Held 300, Held 301, Held 302 and 195 moreShow people$/,
      /^Mail didn't accept the account.*Held 498Show people$/,
      "Somebody who isn't here any moreLook for their account in Mail.",
    ]);
    const asked = () => filters.filter((filter) => filter.startsWith("uuid eq"));
    expect(asked()).toHaveLength(1);
    await checkAccessibility(page);

    const scope = "It isn't certain whether a rule covers them. Approving the rule again can help.";
    const show = button(page, `Show people: ${scope}`);
    await expect(show).toHaveAttribute("aria-expanded", "false");
    await show.press("Enter");
    const rows = page.getByRole("list", { name: scope }).getByRole("listitem");
    await expect(rows).toHaveCount(10);
    await expect(rows.first()).toBeFocused();
    await expect(rows.first()).toHaveText(
      `Held 0Rule Staff. ${scope} They have no username.Update now`,
    );
    await expect(rows.nth(1)).toHaveText("Held 1Rule Staff.Update now");
    await expect(main(page)).toContainText("10 of 300");
    await expect(rows.last()).toContainText("Held 9");
    await checkAccessibility(page);
    await button(page, "Show more").press("Enter");
    await expect(rows).toHaveCount(20);
    await expect(rows.nth(10)).toBeFocused();
    await expect(rows.last()).toContainText("Held 19");
    // Eight names fit in a request.
    expect(asked().length).toBeLessThanOrEqual(6);
    expect(new Set(provisioning.queries)).toEqual(new Set(["status", "details"]));

    // Somebody who leaves the list takes no names with them, and the focus stays in the card.
    await button(page, "Update now for Held 1, rule Staff").click();
    await expect(toast(page, "Held 1 was checked again")).toBeVisible();
    await expect(rows.nth(1)).toContainText("Held 2");
    await expect(page.getByRole("heading", { name: "Needs attention 499" })).toBeFocused();
    await button(page, `Hide people: ${scope}`).click();
    await expect(rows).toHaveCount(0);
    await expect(show).toBeFocused();
  });

  test("follows names that change or that the user may not see any more", async ({ page, api }) => {
    const { entries, filters } = api.directory;
    holdPeople(api, 3);
    await page.goto(pathOf(MAIL));
    const rows = main(page).getByRole("listitem");
    await expect(rows).toContainText(["Held 0", "Held 1", "Held 2"]);
    const uuid = person(1001, "", "").id;
    const index = entries.findIndex((entry) => entry.id === uuid);
    entries[index] = person(1001, "held1", "New Name");
    await reload(page);
    await expect(rows).toContainText(["Held 0", "New Name", "Held 2"]);
    entries.splice(index, 1);
    await reload(page);
    await expect(rows).toContainText(["Held 0", uuid, "Held 2"]);
    // The same request each time, for everybody.
    const asked = filters.filter((filter) => filter.startsWith("uuid eq"));
    expect(new Set(asked).size).toBe(1);
    expect(asked.length).toBeLessThanOrEqual(3);
  });

  test("counts the accounts that it lists, not those of another moment", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    holdPeople(api, 2);
    mail.hiddenHeld = 1;
    mail.health!.held = 0;
    await page.goto(pathOf(MAIL));
    await expect(page.getByRole("heading", { name: "Needs attention 3" })).toBeVisible();
    await expect(main(page).getByRole("listitem")).toHaveCount(2);
    await expect(main(page)).not.toContainText("Every account is up to date.");
    mail.held = [];
    mail.hiddenHeld = 0;
    mail.health!.held = 2;
    await reload(page);
    await expect(page.getByRole("heading", { name: "Needs attention 2" })).toBeVisible();
    await expect(main(page).getByRole("listitem")).toHaveCount(0);
    await expect(main(page)).not.toContainText("Every account is up to date.");
    mail.health!.held = 0;
    await reload(page);
    await expect(main(page)).toContainText("Nobody. Every account is up to date.");
  });

  test("keeps the focus in a group that gets smaller", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    holdPeople(api, 12);
    await page.goto(pathOf(MAIL));
    await page.getByRole("button", { name: /^Show people/ }).click();
    const more = button(page, "Show more");
    await more.focus();
    await expect(more).toBeFocused();
    mail.held = mail.held.slice(0, 11);
    mail.health!.held = 11;
    await reload(page);
    await expect(main(page)).toContainText("10 of 11");
    await expect(more).toBeFocused();
    mail.held = mail.held.slice(0, 9);
    mail.health!.held = 9;
    await reload(page);
    await expect(more).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Hide people/ })).toBeFocused();
  });

  test("counts the people that the user can't see", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    holdPeople(api, 1);
    mail.hiddenHeld = 2;
    mail.health!.held = 3;
    await page.goto(pathOf(MAIL));
    await expect(main(page).getByRole("listitem")).toHaveCount(1);
    await expect(main(page)).toContainText(
      "2 more accounts belong to people you can't see. Ask somebody who can see them in Kanidm.",
    );
    await checkAccessibility(page);
    mail.hiddenHeld = 1;
    mail.health!.held = 2;
    await reload(page);
    await expect(main(page)).toContainText(
      "1 more account belongs to somebody you can't see. Ask somebody who can see them in Kanidm.",
    );
    mail.held = [];
    mail.hiddenHeld = 3;
    mail.health!.held = 3;
    await reload(page);
    await expect(main(page)).toContainText(
      "3 accounts belong to people you can't see. Ask somebody who can see them in Kanidm.",
    );
    await expect(main(page).getByRole("listitem")).toHaveCount(0);
  });

  test("says why nobody is listed", async ({ page, api }) => {
    const { provisioning } = api.directory;
    const mail = provisioning.get("Mail");
    mail.health!.held = 1;
    mail.notListed = "not_reported";
    await page.goto(pathOf(MAIL));
    await expect(main(page)).toContainText(
      "1 account. The settings changed after the last check, so its name appears after the next one.",
    );
    mail.health!.held = 12_000;
    mail.notListed = "too_many";
    await reload(page);
    await expect(main(page)).toContainText(
      "12,000 accounts. There are too many to list. They probably have the same cause, so check the connection and the rules first.",
    );
    await expect(page.getByRole("heading", { name: "Needs attention 12,000" })).toBeVisible();
    await checkAccessibility(page);
    mail.health!.held = 1;
    provisioning.hasHidden = true;
    await reload(page);
    await expect(main(page)).toContainText(
      "1 account. You need to see the rules of Mail to see who it belongs to.",
    );
  });

  test("says that an account keeps its username", async ({ page, api }) => {
    api.directory.provisioning.get("Mail").renamed = "david@example.com";
    await page.goto(pathOf(MAIL));
    await button(page, "Check a person").click();
    await field(page, "Person").fill("dave");
    await inDialog(page, "Check").click();
    const account = dialog(page).getByRole("listitem");
    await expect(account).toContainText(/^Dave SmithRule Staff\./);
    await expect(account).toContainText(
      "The rule now gives the username david@example.com, but the account keeps the one that it has.",
    );
  });

  test("says what an account misses even if it works", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    mail.warnings = ["MissingOptionalAlias", "DisplayNameDifference"];
    await page.goto(pathOf(MAIL));
    await button(page, "Check a person").click();
    await field(page, "Person").fill("dave");
    await inDialog(page, "Check").click();
    await expect(dialog(page).getByRole("listitem")).toContainText(
      /Up to date since .*They have no value for an extra address\. .*The display name in Mail is different\.Up to date$/,
    );
  });

  test("shows only numbers if the names are unknown", async ({ page, api }) => {
    const { provisioning } = api.directory;
    provisioning.get("Mail").health!.held = 2;
    provisioning.queryAnswers["details"] = json("invalidvaluestate", 400);
    await page.goto(pathOf(MAIL));
    await expect(main(page)).toContainText("2 accounts. Who they belong to can't be shown.");
  });

  test("says why somebody has an account", async ({ page, api }) => {
    await page.goto(pathOf(MAIL));
    await button(page, "Check a person").click();
    await inDialog(page, "Check").click();
    await expect(alert(page)).toHaveText("Enter a name.");
    await field(page, "Person").fill("nobody");
    await inDialog(page, "Check").click();
    await expect(alert(page)).toHaveText("Nobody has this username. Check it, then try again.");
    await field(page, "Person").fill("dave");
    await inDialog(page, "Check").click();
    await expect(dialog(page, "Dave Smith in Mail").getByRole("listitem")).toContainText(
      /^dave@example\.comRule Staff\. Because of the group staff\. Up to date since .*Up to date$/,
    );
    await checkAccessibility(page);
    expect(commandsOf(api)).toEqual([]);
    await inDialog(page, "Update now").click();
    await expect(toast(page, "Dave Smith was checked again")).toBeVisible();
    await expect(dialog(page)).toHaveCount(0);
    expect(commandsOf(api)).toHaveLength(1);
  });

  test("updates every account of a person, even if one is held", async ({ page, api }) => {
    const { provisioning } = api.directory;
    const { rules } = provisioning.get("Mail");
    rules[OLD_RULE] = rule({
      name: "Board",
      sources: [{ Person: DAVE.id }],
      primary: { Template: "board.{name}@example.org" },
    });
    await page.goto(pathOf(MAIL));
    await button(page, "Check a person").click();
    await field(page, "Person").fill("dave");
    await inDialog(page, "Check").click();
    await expect(dialog(page).getByRole("listitem")).toHaveCount(2);
    provisioning.answers.push(json({ writer_blocked: "held" }));
    await inDialog(page, "Update now").click();
    await expect(page.getByText("It still needs attention.").first()).toBeVisible();
    expect(commandsOf(api)).toHaveLength(2);
  });

  test("doesn't update what somebody changed since the answer", async ({ page, api }) => {
    await page.goto(pathOf(MAIL));
    await button(page, "Check a person").click();
    await field(page, "Person").fill("dave");
    await inDialog(page, "Check").click();
    await expect(inDialog(page, "Update now")).toBeVisible();
    api.directory.provisioning.get("Mail").revision = OLD_RULE;
    await reload(page);
    await expect(dialog(page)).toContainText("Somebody changed this after you opened it.");
    await expect(inDialog(page, "Update now")).toHaveCount(0);
    expect(commandsOf(api)).toEqual([]);
  });

  test("says if it can't be read again", async ({ page, api }) => {
    const { queryAnswers } = api.directory.provisioning;
    const note = "What you see may be out of date.";
    await page.goto(pathOf(MAIL));
    await expect(main(page)).toContainText("Sending changesYes");
    queryAnswers["status"] = json("internalerror", 500);
    await reload(page);
    await expect(main(page)).toContainText(note);
    delete queryAnswers["status"];
    await reload(page);
    await expect(main(page)).not.toContainText(note);
    await page.goto("/ui/provisioning");
    await expect(link(page, "Mail")).toBeVisible();
    queryAnswers["list"] = json("internalerror", 500);
    await reload(page);
    await expect(main(page)).toContainText(note);
  });

  test("tells what is only expected from what needs attention", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    const check = async (name: string) => {
      await page.goto(pathOf(MAIL));
      await button(page, "Check a person").click();
      await field(page, "Person").fill(name);
      await inDialog(page, "Check").click();
    };
    // The server gives no reason for this one, but says that it is held.
    mail.held = [{ person: DAVE.id, rule: STAFF_RULE, issues: [] }];
    mail.health!.held = 1;
    await check("dave");
    await expect(dialog(page).getByRole("listitem")).toContainText(
      /needs a check\.Needs attention$/,
    );
    mail.held = [{ person: DAVE.id, rule: STAFF_RULE, issues: [], action: "PendingReinstatement" }];
    await check("dave");
    await expect(dialog(page).getByRole("listitem")).toContainText(
      /turn .* back on.*Needs attention$/i,
    );
    // The saved account is suspended, but the application doesn't have it any more.
    mail.held[0]!.issues = ["MissingLinkedUser"];
    await check("dave");
    await expect(dialog(page).getByRole("listitem")).toContainText(
      /Staff\. [^.]*\. Their account was deleted in Mail\.Needs attention$/,
    );
    mail.held = [];
    mail.health = { ...HEALTHY(), completed_at: null };
    await check("dave");
    await expect(dialog(page).getByRole("listitem")).toContainText(/about to be created\.Waiting$/);
    await inDialog(page, "Close").click();
    await expect(main(page)).toContainText("Waiting to be sentNot known yet");
    mail.rules[STAFF_RULE]!.sources = [];
    await check("dave");
    await expect(dialog(page)).toContainText("They don't get an account");
    await expect(dialog(page).getByRole("listitem")).toHaveCount(0);
  });

  test("doesn't take a hidden answer for no account", async ({ page, api }) => {
    const { provisioning } = api.directory;
    provisioning.queryAnswers["explain"] = json({ explanation: null });
    await page.goto(pathOf(MAIL));
    await button(page, "Check a person").click();
    await field(page, "Person").fill("carol");
    await inDialog(page, "Check").click();
    await expect(dialog(page)).toContainText("You can't see everything that decides");
    await expect(dialog(page)).not.toContainText("They don't get an account");
  });
});

test.describe("rules", () => {
  test("are listed with their people and usernames", async ({ page, api }) => {
    await openTab(page, MAIL, "Rules");
    const rules = main(page).getByRole("listitem");
    await expect(rules).toHaveText([
      "Staffstaff, Carol Jones{name}@example.com2 accounts",
      "InternsIt gives nobody an account, and none of its accounts is known to be active.Retired",
    ]);
    // Retiring doesn't wait for the application.
    const { provisioning } = api.directory;
    provisioning.stillActive = { [OLD_RULE]: 2 };
    await reload(page);
    await expect(rules.last()).toContainText("but 2 accounts are still active.");
    provisioning.stillActive = {};
    await reload(page);
    await expect(rules.last()).toContainText("none of its accounts is known to be active.");
    await checkAccessibility(page);
    await link(page, "Interns").click();
    await expect(main(page)).toContainText("This rule is retired, so it gives nobody an account.");
    await expect(button(page, "Edit")).toHaveCount(0);
    await expect(button(page, "Retire")).toHaveCount(0);
  });

  test("are hidden with the people that they use", async ({ page, api }) => {
    api.directory.provisioning.hasHidden = true;
    await openTab(page, MAIL, "Rules");
    await expect(main(page)).toContainText("You can't see the rules");
    await expect(button(page, "New rule")).toHaveCount(0);
    await page.goto(RULE_PATH);
    await expect(heading(page)).toHaveText("Rule not found");
    await link(page, "Go to provisioning").click();
    await expect(page).toHaveURL("/ui/provisioning");
  });

  test("are checked before they are saved", async ({ page, api }) => {
    await openTab(page, MAIL, "Rules");
    await button(page, "New rule").click();
    await field(page, "Name").fill("Board");
    await field(page, "Username in Mail").selectOption("Own pattern");
    await inDialog(page, "Insert a value").click();
    await expect(page.getByRole("menuitem", { name: "Username" })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Display name" })).toHaveCount(0);
    await expect(page.getByRole("menuitem", { name: "UUID" })).toHaveCount(0);
    await page.keyboard.press("Escape");
    const attempts = [
      ["{firstname}@example.com", "There's no value called {firstname}."],
      ["{displayname}@example.com", "{displayname} can't be used in a username."],
      ["{uuid}@example.com", "{uuid} can only be used in an extra address."],
      ["{name@example.com", "Every { needs a } after it."],
      ["{name}", "Enter an email address."],
      ["{name}@example.net", "Use one of the allowed domains: example.com, example.org."],
    ] as const;
    for (const [pattern, problem] of attempts) {
      await field(page, "Pattern").fill(pattern);
      await inDialog(page, "Create").click();
      await expect(alert(page)).toHaveText(problem);
    }
    expect(commandsOf(api)).toEqual([]);
    await field(page, "Pattern").fill("board.{name}@example.org");
    await inDialog(page, "Create").click();
    await expect(heading(page)).toHaveText("Board");
    await expect(main(page)).toContainText(
      "board.{name}@example.org, for example board.alice@example.org",
    );
  });
});

test.describe("one rule", () => {
  test("can be changed without touching anything else", async ({ page, api }) => {
    const before = structuredClone(MAIL.rules[STAFF_RULE]);
    await page.goto(RULE_PATH);
    await checkAccessibility(page);
    await button(page, "Edit").click();
    await expect(field(page, "Name")).toBeFocused();
    await field(page, "Name").fill("Everybody");
    await field(page, "Domain").selectOption("example.org");
    await field(page, "Display name").selectOption("Own pattern");
    await field(page, "Pattern for the display name").fill("{displayname} (work)");
    await field(page, "If the display name is changed in Mail").selectOption("Leave it");
    await checkAccessibility(page);
    await button(page, "Save").click();
    await expect(heading(page)).toHaveText("Everybody");
    await expect(toast(page, "Saved")).toBeVisible();
    expect(api.directory.provisioning.get("Mail").rules[STAFF_RULE]).toEqual({
      ...before,
      name: "Everybody",
      primary: { Template: "{name}@example.org" },
      display_mapping: { Template: "{displayname} (work)" },
      display_ownership: "InitialOnly",
    });
  });

  test("keeps what somebody else changed meanwhile", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    await page.goto(RULE_PATH);
    await button(page, "Edit").click();
    await field(page, "Name").fill("Everybody");
    mail.revision = OLD_RULE;
    mail.rules[STAFF_RULE]!.sources.push({ Group: EVERYBODY.id });
    await button(page, "Save").click();
    await expect(alert(page)).toHaveText(
      "Somebody else changed this rule meanwhile. Save again to use your changes, or cancel to see theirs.",
    );
    await expect(field(page, "Name")).toHaveValue("Everybody");
    await expect(link(page, "idm_all_persons")).toBeVisible();
    // Another change after that is not covered by the first warning.
    mail.revision = STAFF_RULE;
    mail.rules[STAFF_RULE]!.name = "Colleagues";
    await reload(page);
    await expect(heading(page)).toHaveText("Colleagues");
    await expect(main(page)).not.toContainText("Somebody else changed this rule meanwhile.");
    await button(page, "Save").click();
    await expect(main(page)).toContainText("Somebody else changed this rule meanwhile.");
    expect(mail.rules[STAFF_RULE]!.name).toBe("Colleagues");
    await button(page, "Save").click();
    await expect(heading(page)).toHaveText("Everybody");
    expect(mail.rules[STAFF_RULE]!.sources).toHaveLength(3);
  });

  test("finds a group by its name among many", async ({ page, api }) => {
    const { sources } = api.directory.provisioning.get("Mail").rules[STAFF_RULE]!;
    sources.push(...Array.from({ length: 20 }, () => ({ Person: crypto.randomUUID() })));
    await page.goto(RULE_PATH);
    await field(page, "Search people and groups").fill("staff");
    await expect(link(page, "staff")).toBeVisible();
    await expect(link(page, "Carol Jones")).toHaveCount(0);
  });

  test("gets people and groups by name", async ({ page, api }) => {
    await page.goto(RULE_PATH);
    await button(page, "Add").click();
    await field(page, "Name").fill("robot");
    await inDialog(page, "Add").click();
    await expect(alert(page)).toHaveText(
      "No person or group has this name. Check it, then try again.",
    );
    await field(page, "Name").fill("carol");
    await inDialog(page, "Add").click();
    await expect(alert(page)).toHaveText("This is already in the list.");
    expect(commandsOf(api)).toEqual([]);
    await field(page, "Name").fill("dave");
    await inDialog(page, "Add").click();
    await expect(link(page, "Dave Smith")).toBeVisible();
    expect(api.directory.provisioning.get("Mail").rules[STAFF_RULE]!.sources).toContainEqual({
      Person: DAVE.id,
    });
  });

  test("shows who loses their account, and saves exactly that", async ({ page, api }) => {
    await page.goto(RULE_PATH);
    await button(page, "Remove staff").click();
    await expect(dialog(page, "Remove staff from Staff?")).toContainText(
      "This person no longer gets an account in Mail. If they have one, it's suspended, not deleted.",
    );
    // Carol was also chosen herself.
    await expect(dialog(page).getByRole("listitem")).toHaveText(["Dave Smithdave"]);
    await checkAccessibility(page);
    await inDialog(page, "Remove").click();
    await expect(toast(page, "Removed")).toBeVisible();
    await expect(dialog(page)).toHaveCount(0);
    await expect(link(page, "staff")).toHaveCount(0);
    const { sources, ...kept } = MAIL.rules[STAFF_RULE]!;
    const proposal = {
      revision: MAIL.revision,
      rules: { [STAFF_RULE]: { ...kept, sources: sources.slice(1) } },
      loss_threshold: null,
    };
    expect(commandsOf(api)).toEqual([
      {
        apply: {
          proposal,
          confirmation: {
            actor: ALICE.uuid,
            destination: MAIL.destination,
            proposal,
            losses: [{ assignment: expect.any(String), person: DAVE.id, rule: STAFF_RULE }],
            additions: [],
            previous_threshold: 0,
          },
        },
      },
    ]);
    // Everything that the dialog asked for was before the change.
    const previews = api.directory.provisioning.queries.filter(
      (query) => typeof query === "object",
    );
    expect(previews).toHaveLength(1);
  });

  test("says that nobody loses their account", async ({ page }) => {
    await page.goto(RULE_PATH);
    await button(page, "Remove Carol Jones").click();
    await expect(dialog(page)).toContainText("Nobody loses their account in Mail.");
    await expect(dialog(page).getByRole("listitem")).toHaveCount(0);
  });

  test("shows the people again if they changed", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    await page.goto(RULE_PATH);
    await button(page, "Remove staff").click();
    await expect(dialog(page).getByRole("listitem")).toHaveCount(1);
    mail.revision = OLD_RULE;
    mail.rules[STAFF_RULE]!.sources.pop();
    await inDialog(page, "Remove").click();
    await expect(dialog(page)).toContainText("The people changed since you opened this.");
    await expect(dialog(page).getByRole("listitem")).toHaveCount(2);
    expect(commandsOf(api)).toHaveLength(1);
    expect(mail.rules[STAFF_RULE]!.sources).toHaveLength(1);
  });

  test("checks again who loses their account after a refusal", async ({ page, api }) => {
    const { provisioning, entries } = api.directory;
    await page.goto(RULE_PATH);
    await button(page, "Remove staff").click();
    await expect(dialog(page).getByRole("listitem")).toHaveCount(1);
    // Somebody joins the group, which is no change to the destination.
    const erin = person(3, "erin", "Erin Brown");
    const index = entries.findIndex(({ id }) => id === STAFF.id);
    entries[index] = { ...STAFF, member: [...STAFF.member!, erin.id] };
    entries.push(erin);
    await inDialog(page, "Remove").click();
    await expect(dialog(page)).toContainText("The people changed since you opened this.");
    await expect(dialog(page).getByRole("listitem")).toHaveCount(2);
    expect(provisioning.get("Mail").revision).toBe(MAIL.revision);
    await inDialog(page, "Remove").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(provisioning.get("Mail").rules[STAFF_RULE]!.sources).toHaveLength(1);
  });

  test("can't end accounts of people that the user can't see", async ({ page, api }) => {
    api.directory.provisioning.queryAnswers["preview"] = json("accessdenied", 403);
    await page.goto(RULE_PATH);
    await button(page, "Remove staff").click();
    await expect(dialog(page)).toContainText(
      "You can't see everybody who would lose their account.",
    );
    await expect(inDialog(page, "Remove")).toHaveCount(0);
    await inDialog(page, "Close").click();
    expect(commandsOf(api)).toEqual([]);
  });

  test("retires for good", async ({ page, api }) => {
    await page.goto(RULE_PATH);
    await button(page, "Retire").click();
    await expect(dialog(page, "Retire Staff?")).toContainText("This can't be undone.");
    await expect(dialog(page).getByRole("listitem")).toHaveCount(2);
    await inDialog(page, "Retire").click();
    await expect(main(page)).toContainText("This rule is retired");
    await expect(page.getByText("Who gets an account")).toHaveCount(0);
    expect(api.directory.provisioning.get("Mail").rules[STAFF_RULE]).toMatchObject({
      retired: true,
      sources: MAIL.rules[STAFF_RULE]!.sources,
    });
  });

  test("can be approved again", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    await page.goto(RULE_PATH);
    await button(page, "Approve again").click();
    await expect(dialog(page, "Approve Staff again?")).toContainText(
      "You approve who gets an account in Mail with this rule, and what is sent.",
    );
    await checkAccessibility(page);
    // Nobody approves what they have not seen.
    mail.revision = OLD_RULE;
    mail.rules[STAFF_RULE]!.primary = { Template: "{name}@example.org" };
    await reload(page);
    await expect(dialog(page)).toContainText("Somebody changed this after you opened it.");
    await expect(inDialog(page, "Approve again")).toHaveCount(0);
    await inDialog(page, "Close").click();
    await button(page, "Approve again").click();
    await inDialog(page, "Approve again").click();
    await expect(toast(page, "Approved")).toBeVisible();
    expect(commandsOf(api)).toEqual([{ reapprove: { revision: OLD_RULE, rule: STAFF_RULE } }]);
  });

  test("says why another try fails after a conflict", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    await page.goto(RULE_PATH);
    await button(page, "Edit").click();
    await field(page, "Name").fill("Everybody");
    mail.revision = OLD_RULE;
    mail.rules[STAFF_RULE]!.sources.push({ Group: EVERYBODY.id });
    await button(page, "Save").click();
    const conflict = "Somebody else changed this rule meanwhile.";
    await expect(main(page)).toContainText(conflict);
    api.directory.provisioning.answers.push(json("invalidattribute", 400));
    await button(page, "Save").click();
    await expect(main(page)).not.toContainText(conflict);
    await expect(alert(page)).toBeVisible();
    await expect(field(page, "Name")).toHaveValue("Everybody");
  });

  test("isn't approved while a form hides what it sends", async ({ page }) => {
    await page.goto(RULE_PATH);
    await button(page, "Edit").click();
    await expect(field(page, "Name")).toBeFocused();
    await expect(button(page, "Approve again")).toHaveCount(0);
    await button(page, "Cancel").click();
    await expect(button(page, "Approve again")).toBeVisible();
  });

  test("names everybody who gets an extra address", async ({ page, api }) => {
    const [alias] = Object.values(
      api.directory.provisioning.get("Mail").rules[STAFF_RULE]!.aliases,
    );
    alias!.sources = [{ Person: DAVE.id }, { Group: STAFF.id }];
    await page.goto(RULE_PATH);
    await expect(main(page)).toContainText("Only 2 people and groups: Dave Smith, staff.");
    await button(page, "Change help.{name}@example.org").click();
    await expect(field(page, "Who gets it")).toHaveValue("kept");
    await expect(dialog(page)).toContainText("Only 2 people and groups: Dave Smith, staff.");
    await inDialog(page, "Cancel").click();
    alias!.sources = [{ Person: DAVE.id }];
    await reload(page);
    await expect(main(page)).toContainText("Only Dave Smith.");
  });

  test("isn't approved with what changed while editing was unlocked", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    api.lock();
    await page.goto(RULE_PATH);
    await button(page, "Approve again").click();
    const unlocking = dialog(page, "Unlock editing");
    await unlocking.getByLabel("Password").fill(PASSWORD);
    await unlocking.getByLabel("Authenticator code").fill(CODE);
    mail.revision = OLD_RULE;
    mail.rules[STAFF_RULE]!.primary = { Template: "{name}@example.org" };
    await unlocking.getByRole("button", { name: "Unlock", exact: true }).click();
    await expect(dialog(page, "Approve Staff again?")).toContainText(
      "Somebody changed this after you opened it.",
    );
    await expect(inDialog(page, "Approve again")).toHaveCount(0);
    expect(commandsOf(api)).toEqual([]);
  });

  for (const right of ["routing", "display", "group", "assign"] as const) {
    test(`can't be approved again without the right to ${right}`, async ({ page, api }) => {
      api.directory.provisioning.access[right] = false;
      await page.goto(RULE_PATH);
      await expect(button(page, "Retire")).toBeVisible();
      await expect(button(page, "Approve again")).toHaveCount(0);
    });
  }

  test("lets go of its people and groups once it is retired", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    const before = { ...mail.rules[STAFF_RULE]!, retired: true };
    mail.rules[STAFF_RULE] = before;
    await page.goto(RULE_PATH);
    await expect(button(page, "Approve again")).toHaveCount(0);
    await button(page, "Remove people and groups").click();
    await expect(dialog(page)).toContainText("The rule stays retired");
    await checkAccessibility(page);
    await inDialog(page, "Remove").click();
    await expect(toast(page, "Removed")).toBeVisible();
    await expect(button(page, "Remove people and groups")).toHaveCount(0);
    const [[id, alias] = []] = Object.entries(before.aliases);
    expect(mail.rules[STAFF_RULE]).toEqual({
      ...before,
      sources: [],
      aliases: { [id!]: { ...alias, sources: [] } },
    });
  });

  test("doesn't undo what somebody else changed about an address", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    const [alias] = Object.values(mail.rules[STAFF_RULE]!.aliases);
    alias!.sources = null;
    await page.goto(RULE_PATH);
    await button(page, "Change help.{name}@example.org").click();
    await expect(field(page, "Who gets it")).toHaveValue("everybody");
    // Something else about the destination is no problem.
    mail.revision = OLD_RULE;
    await reload(page);
    await expect(inDialog(page, "Save")).toBeVisible();
    alias!.sources = [{ Group: HELPDESK.id }];
    mail.revision = STAFF_RULE;
    await reload(page);
    await expect(dialog(page)).toContainText("Somebody changed this after you opened it.");
    await expect(inDialog(page, "Save")).toHaveCount(0);
    expect(commandsOf(api)).toEqual([]);
  });

  test("manages extra addresses", async ({ page, api }) => {
    const aliases = () =>
      Object.values(api.directory.provisioning.get("Mail").rules[STAFF_RULE]!.aliases);
    await page.goto(RULE_PATH);
    await expect(main(page)).toContainText(
      "help.{name}@example.orgOnly members of helpdesk. Required.",
    );
    await button(page, "Add address").click();
    await field(page, "Address").fill("{name}@example.net");
    await inDialog(page, "Add").click();
    await expect(alert(page)).toHaveText(
      "Use one of the allowed domains: example.com, example.org.",
    );
    await checkAccessibility(page);
    await field(page, "Address").fill("@example.org");
    await field(page, "Address").press("Home");
    await inDialog(page, "Insert a value").click();
    await page.getByRole("menuitem", { name: "Username" }).click();
    await expect(field(page, "Address")).toHaveValue("{name}@example.org");
    await expect(field(page, "Address")).toBeFocused();
    await field(page, "Who gets it").selectOption("Only members of one group");
    await inDialog(page, "Add").click();
    await expect(alert(page)).toHaveText("Enter a name.");
    await field(page, "Group").fill("nobody");
    await inDialog(page, "Add").click();
    await expect(alert(page)).toHaveText("No group has this name. Check it, then try again.");
    await field(page, "Group").fill("");
    await field(page, "Group").click();
    await page.getByRole("option", { name: "staff", exact: true }).click();
    await expect(field(page, "Group")).toHaveValue("staff");
    await inDialog(page, "Add").click();
    await expect(main(page)).toContainText(
      "{name}@example.orgOnly members of staff. Left out if somebody has no value for it.",
    );
    expect(aliases().at(-1)).toEqual({
      value: { Template: "{name}@example.org" },
      required: false,
      sources: [{ Group: STAFF.id }],
    });
    await button(page, "Change help.{name}@example.org").click();
    await expect(field(page, "Who gets it")).toHaveValue("members");
    await expect(field(page, "Group")).toHaveValue("helpdesk");
    await field(page, "Who gets it").selectOption("Everybody that this rule covers");
    await inDialog(page, "Save").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(aliases()[0]).toMatchObject({ required: true, sources: null });
    await button(page, "Remove help.{name}@example.org").click();
    await inDialog(page, "Remove").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(aliases()).toHaveLength(1);
  });

  test("says who learns the UUID of a person from an address", async ({ page, api }) => {
    const note =
      "Mail and everybody who sees the address learn the person's UUID. It never changes, so it can be used to recognise them in other applications too.";
    const example =
      "For example 00000000-0000-0000-0000-000000000000@example.org, but with each person's own values.";
    await page.goto(RULE_PATH);
    await button(page, "Add address").click();
    const address = field(page, "Address");
    await address.fill("{name}@example.org");
    // Screen readers only announce what appears in a region that was there before.
    await dialog(page)
      .locator("[aria-live=polite]")
      .evaluate((region) => region.setAttribute("data-before", ""));
    const announced = dialog(page).locator("[data-before]");
    await expect(announced).toHaveText("");
    await expect(dialog(page)).not.toContainText("For example");
    await address.fill("@example.org");
    await address.press("Home");
    await inDialog(page, "Insert a value").click();
    await page.getByRole("menuitem", { name: "UUID" }).click();
    await expect(address).toBeFocused();
    await expect(address).toHaveValue("{uuid}@example.org");
    await expect(dialog(page)).toContainText(example);
    await expect(announced).toHaveText(note);
    await expect(address).toHaveAccessibleDescription(new RegExp(`${example} ${note}`));
    await checkAccessibility(page);

    // What the server refuses about it. The text stays.
    for (const [text, problem] of [
      [
        "{uuid|lowercase}@example.org",
        "Write {uuid} with nothing else in the braces. It's always lowercase.",
      ],
      [
        `${"x".repeat(29)}{uuid}@example.org`,
        "Use at most 64 characters before the @. {uuid} counts as 36.",
      ],
      ["{UUID}@example.org", "There's no value called {UUID}."],
      ["{uuid}@example.net", "Use one of the allowed domains: example.com, example.org."],
    ] as const) {
      await address.fill(text);
      await expect(dialog(page)).not.toContainText("For example");
      await inDialog(page, "Add").click();
      await expect(alert(page)).toHaveText(problem);
      await expect(address).toHaveValue(text);
      await expect(address).toBeFocused();
    }
    expect(commandsOf(api)).toEqual([]);
    // Only the page itself has asked for something.
    expect(new Set(api.directory.provisioning.queries)).toEqual(new Set(["status", "details"]));
    await address.fill("{uuid}@example.org");
    api.directory.provisioning.answers.push(json("accessdenied", 403));
    await inDialog(page, "Add").click();
    await expect(alert(page)).toContainText("Nothing was changed.");
    await expect(address).toHaveValue("{uuid}@example.org");
    await expect(dialog(page)).toContainText(note);

    await inDialog(page, "Add").click();
    await expect(toast(page, "Added")).toBeVisible();
    await expect(main(page)).toContainText("{uuid}@example.orgEverybody that this rule covers.");
    const aliases = Object.values(
      api.directory.provisioning.get("Mail").rules[STAFF_RULE]!.aliases,
    );
    expect(aliases.at(-1)).toEqual({
      value: { Template: "{uuid}@example.org" },
      required: false,
      sources: null,
    });
    await button(page, "Change {uuid}@example.org").click();
    await expect(address).toHaveAccessibleDescription(new RegExp(note));
  });

  test("doesn't offer a UUID for a display name", async ({ page, api }) => {
    await page.goto(RULE_PATH);
    await button(page, "Edit").click();
    await field(page, "Display name").selectOption("Own pattern");
    await button(page, "Insert a value").click();
    await expect(page.getByRole("menuitem", { name: "Display name" })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "UUID" })).toHaveCount(0);
    await page.keyboard.press("Escape");
    await field(page, "Pattern for the display name").fill("{uuid}");
    await button(page, "Save").click();
    await expect(alert(page)).toHaveText("{uuid} can only be used in an extra address.");
    expect(commandsOf(api)).toEqual([]);
  });

  test("never undoes a change to an address whose answer was lost", async ({ page, api }) => {
    const { provisioning } = api.directory;
    const { rules } = provisioning.get("Mail");
    await page.goto(RULE_PATH);
    await button(page, "Add address").click();
    await field(page, "Address").fill("{name}@example.org");
    provisioning.answers.push(unreachable);
    await inDialog(page, "Add").click();
    await expect(dialog(page).getByRole("alert")).toBeVisible();
    expect(commandsOf(api)).toHaveLength(1);
    // It was added, and somebody has changed it since.
    const sent = JSON.stringify(commandsOf(api)[0]);
    const known = Object.keys(rules[STAFF_RULE]!.aliases);
    const [added] = [...sent.matchAll(/"([0-9a-f-]{36})":\{"value"/g)]
      .map(([, uuid]) => uuid!)
      .filter((uuid) => !known.includes(uuid));
    rules[STAFF_RULE]!.aliases[added!] = {
      value: { Template: "{name}@example.com" },
      required: true,
      sources: null,
    };
    await reload(page);
    await expect(dialog(page)).toContainText("Somebody changed this after you opened it.");
    await expect(inDialog(page, "Add")).toHaveCount(0);
    expect(commandsOf(api)).toHaveLength(1);
  });

  test("offers only what the user can change", async ({ page, api }) => {
    const { provisioning } = api.directory;
    provisioning.access = { ...provisioning.access, group: false, rules: false };
    await page.goto(RULE_PATH);
    await expect(button(page, "Remove Carol Jones")).toBeVisible();
    await expect(button(page, "Remove staff")).toHaveCount(0);
    for (const name of ["Edit", "Retire", "Add address"]) {
      await expect(button(page, name)).toHaveCount(0);
    }
  });
});

test.describe("connection", () => {
  test("replaces the token without keeping it", async ({ page, api }) => {
    await openTab(page, MAIL, "Connection");
    await checkAccessibility(page);
    await button(page, "Replace the access token").click();
    await inDialog(page, "Save").click();
    await expect(alert(page)).toHaveText("Enter the token.");
    await field(page, "Access token").fill("two words");
    await inDialog(page, "Save").click();
    await expect(alert(page)).toHaveText(
      "A token has no spaces or special letters. Copy it again.",
    );
    await field(page, "Access token").fill("synthetic-token");
    api.directory.provisioning.answers.push(json("internal", 500));
    await inDialog(page, "Save").click();
    await expect(alert(page)).toBeVisible();
    expect(commandsOf(api)).toHaveLength(1);
    await inDialog(page, "Save").click();
    await expect(dialog(page)).toHaveCount(0);
    await expect(main(page)).toContainText("Saved, but not tested yet.");
    expect(commandsOf(api).at(-1)).toEqual({
      set_credential: { revision: MAIL.revision, token: "synthetic-token" },
    });
    const kept = await page.evaluate(() =>
      JSON.stringify([
        Object.entries(localStorage),
        Object.entries(sessionStorage),
        history.state,
        location.href,
        document.body.innerHTML,
      ]),
    );
    expect(kept).not.toContain("synthetic-token");
  });

  test("doesn't save a token for another address", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    await openTab(page, MAIL, "Connection");
    await button(page, "Replace the access token").click();
    await field(page, "Access token").fill("synthetic-token");
    mail.revision = STAFF_RULE;
    mail.endpoint = "https://other.example.com/scim/v2";
    await reload(page);
    await expect(dialog(page)).toContainText("Somebody changed this after you opened it.");
    await expect(inDialog(page, "Save")).toHaveCount(0);
    expect(commandsOf(api)).toEqual([]);
  });

  test("doesn't save a token for an address that changed while editing was locked", async ({
    page,
    api,
  }) => {
    const mail = api.directory.provisioning.get("Mail");
    await openTab(page, MAIL, "Connection");
    await button(page, "Replace the access token").click();
    await field(page, "Access token").fill("synthetic-token");
    api.lock();
    mail.revision = STAFF_RULE;
    mail.endpoint = "https://other.example.com/scim/v2";
    await reload(page);
    await expect(dialog(page)).toContainText("Somebody changed this after you opened it.");
    api.unlock();
    await reload(page);
    await expect(inDialog(page, "Save")).toHaveCount(0);
    expect(commandsOf(api)).toEqual([]);
  });

  test("generates a token to copy", async ({ page, context, api }) => {
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    await openTab(page, MAIL, "Connection");
    const generate = async () => {
      await button(page, "Replace the access token").click();
      await field(page, "Where the token comes from").selectOption("Generate one here");
      await expect(field(page, "Access token")).toHaveCount(0);
      await inDialog(page, "Copy the token").click();
      await expect(dialog(page).getByRole("status")).toHaveText("Copied");
      return page.evaluate(() => navigator.clipboard.readText());
    };
    const unused = await generate();
    await checkAccessibility(page);
    await inDialog(page, "Cancel").click();
    const token = await generate();
    // This has 256 random bits.
    expect(token).toMatch(/^[\w-]{43}$/);
    expect(token).not.toBe(unused);
    await expect(dialog(page)).toContainText(token);
    await inDialog(page, "Save").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(commandsOf(api)).toEqual([{ set_credential: { revision: MAIL.revision, token } }]);
    expect(await page.content()).not.toContain(token);
  });

  test("tests the token", async ({ page, api }) => {
    api.directory.provisioning.get("Mail").tested = null;
    await openTab(page, MAIL, "Connection");
    await button(page, "Test the token").click();
    await expect(toast(page, "The token works")).toBeVisible();
    await expect(main(page)).toContainText("Works. Tested on");
    api.directory.provisioning.get("Mail").tested = { at: secondsAgo(60), verified: false };
    await page.reload();
    await tab(page, "Connection").click();
    await expect(main(page)).toContainText("Didn't work on");
    api.directory.provisioning.answers.push(json({ writer_blocked: "credential_rejected" }));
    await button(page, "Test the token").click();
    await expect(toast(page, "Mail refuses the access token")).toBeVisible();
    expect(commandsOf(api)).toHaveLength(2);
  });

  test("turns it off with the token or the address", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    await openTab(page, MAIL, "Connection");
    await button(page, "Remove the token").click();
    await inDialog(page, "Remove").click();
    await expect(main(page)).toContainText("None yet.");
    expect(mail).toMatchObject({ enabled: false, configured: false });
    await button(page, "Change the address").click();
    await field(page, "New address").fill("https://mail.example.com/scim/v2/");
    await inDialog(page, "Change").click();
    await expect(alert(page)).toHaveText("This is the current address.");
    await field(page, "New address").fill("https://mail.example.org/scim/v2");
    await inDialog(page, "Change").click();
    await expect(main(page)).toContainText("https://mail.example.org/scim/v2");
    expect(mail.designation).toBeNull();
  });

  test("changes the name, and shows how addresses work", async ({ page, api }) => {
    await openTab(page, MAIL, "Connection");
    await expect(main(page)).toContainText("Allowed domainsexample.com, example.org");
    await button(page, "Edit").click();
    await field(page, "Name").fill(" ");
    await button(page, "Save").click();
    await expect(alert(page)).toHaveText("Enter a name.");
    await field(page, "Name").fill("Post");
    await button(page, "Save").click();
    await expect(heading(page)).toHaveText("Post");
    expect(commandsOf(api)).toEqual([
      { rename_destination: { revision: MAIL.revision, name: "Post" } },
    ]);
  });

  test("never puts an old name back", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    await openTab(page, MAIL, "Connection");
    await button(page, "Edit").click();
    mail.name = "Post";
    await reload(page);
    await expect(heading(page)).toHaveText("Post");
    await button(page, "Save").click();
    await expect(field(page, "Name")).toHaveCount(0);
    expect(commandsOf(api)).toEqual([]);

    await button(page, "Edit").click();
    await field(page, "Name").fill("Letters");
    mail.name = "Parcels";
    await reload(page);
    await expect(heading(page)).toHaveText("Parcels");
    await button(page, "Save").click();
    await expect(main(page)).toContainText("Somebody else changed the name to Parcels meanwhile.");
    expect(commandsOf(api)).toEqual([]);
    await button(page, "Save").click();
    await expect(heading(page)).toHaveText("Letters");
  });
});

/** What each button asks about, on which tab or page. */
const DECISIONS: [
  name: string,
  page: string,
  action: string,
  prepare?: Partial<MockDestination>,
][] = [
  ["Change the address", "Connection", "Change"],
  ["Replace the access token", "Connection", "Save"],
  ["Remove the token", "Connection", "Remove"],
  ["Stop this server", "Advanced", "Stop"],
  ["Start this server", "Advanced", "Start", { isActive: false }],
  ["Move to another server", "Advanced", "Stop this server"],
  ["Resume", "Overview", "Resume", { paused: true }],
  ["Add", "rule", "Add"],
  ["Remove help.{name}@example.org", "rule", "Remove"],
];

for (const [name, place, action, prepare] of DECISIONS) {
  test(`"${name}" is not about what somebody changed meanwhile`, async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    Object.assign(mail, prepare);
    if (place === "rule") {
      await page.goto(RULE_PATH);
    } else {
      await openTab(page, MAIL, place);
    }
    await button(page, name).first().click();
    await expect(inDialog(page, action)).toBeVisible();
    mail.revision = OLD_RULE;
    await reload(page);
    await expect(dialog(page)).toContainText("Somebody changed this after you opened it.");
    await expect(inDialog(page, action)).toHaveCount(0);
    await inDialog(page, "Close").click();
    await button(page, name).first().click();
    await expect(inDialog(page, action)).toBeVisible();
    expect(commandsOf(api)).toEqual([]);
  });
}

test.describe("the server that sends changes", () => {
  for (const [name, action, prepare] of [
    ["Start this server", "Start", { isActive: false }],
    ["Use this server", "Use this server", { designation: null, health: null }],
  ] as const) {
    test(`"${name}" is not about another one that answers meanwhile`, async ({ page, api }) => {
      const { provisioning } = api.directory;
      Object.assign(provisioning.get("Mail"), prepare);
      await openTab(page, MAIL, "Advanced");
      await button(page, name).click();
      await expect(inDialog(page, action)).toBeVisible();
      provisioning.server = OTHER_SERVER;
      await reload(page);
      await expect(dialog(page)).toContainText("Somebody changed this after you opened it.");
      await expect(inDialog(page, action)).toHaveCount(0);
      expect(commandsOf(api)).toEqual([]);
    });
  }

  test("is chosen again if it can't go on after a restore", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    const { replica, generation } = mail.designation!;
    Object.assign(mail, { isActive: false, restored: generation });
    await openTab(page, MAIL, "Advanced");
    // Only a server that runs can say that it has stopped for good.
    await expect(button(page, "Move to another server")).toHaveCount(0);
    await button(page, "Start this server").click();
    await dialog(page).getByRole("checkbox").check();
    await inDialog(page, "Start").click();
    await expect(toast(page, "Started")).toBeVisible();
    await expect(dialog(page)).toHaveCount(0);
    expect(mail.isActive).toBe(true);
    expect(mail.designation!.generation).not.toBe(generation);
    const { revision } = mail;
    expect(commandsOf(api)).toEqual([
      { activate: { revision: MAIL.revision, generation, previous_writer_isolated: true } },
      { designate: { revision: MAIL.revision, replica } },
      {
        activate: {
          revision,
          generation: mail.designation!.generation,
          previous_writer_isolated: true,
        },
      },
    ]);
  });

  test("stops, starts and stops for good", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    await openTab(page, MAIL, "Advanced");
    await expect(main(page)).toContainText(`This server${THIS_SERVER}In use`);
    await checkAccessibility(page);
    await button(page, "Stop this server").click();
    await inDialog(page, "Stop").click();
    await expect(dialog(page)).toHaveCount(0);
    await button(page, "Start this server").click();
    await inDialog(page, "Start").click();
    await expect(alert(page)).toHaveText("Confirm this first.");
    expect(mail.isActive).toBe(false);
    await dialog(page).getByRole("checkbox").press("Space");
    await inDialog(page, "Start").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(mail.isActive).toBe(true);
    await button(page, "Move to another server").click();
    await inDialog(page, "Stop this server").click();
    await expect(main(page)).toContainText("It has stopped for good.");
    const { revision, designation } = MAIL;
    const writer = { revision, generation: designation!.generation };
    expect(commandsOf(api)).toEqual([
      { deactivate: writer },
      { activate: { ...writer, previous_writer_isolated: true } },
      { drain: writer },
    ]);
  });

  test("takes over only after the other one has stopped", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    mail.designation!.replica = OTHER_SERVER;
    await openTab(page, MAIL, "Advanced");
    await expect(main(page)).toContainText(`Another server${OTHER_SERVER}Last heard from on`);
    await expect(button(page, "Stop this server")).toHaveCount(0);
    await button(page, "Use this server").click();
    await inDialog(page, "Use this server").click();
    await expect(alert(page)).toHaveText("Confirm this first.");
    expect(commandsOf(api)).toEqual([]);
    await dialog(page).getByRole("checkbox").check();
    await inDialog(page, "Use this server").click();
    await expect(toast(page, "This server now sends the changes")).toBeVisible();
    expect(commandsOf(api)).toEqual([
      { designate: { revision: MAIL.revision, replica: THIS_SERVER } },
      {
        activate: {
          revision: mail.revision,
          generation: mail.designation!.generation,
          previous_writer_isolated: true,
        },
      },
    ]);
  });

  test("asks about a server that somebody chose meanwhile", async ({ page, api }) => {
    const files = api.directory.provisioning.get("Files");
    Object.assign(files, { designation: null, isActive: false });
    await page.goto(pathOf(READY));
    await button(page, "Use this server").click();
    await expect(dialog(page).getByRole("checkbox")).toHaveCount(0);
    files.revision = OLD_RULE;
    files.designation = { replica: OTHER_SERVER, generation: STAFF_RULE };
    await reload(page);
    await expect(dialog(page)).toContainText("Somebody changed this after you opened it.");
    await expect(inDialog(page, "Use this server")).toHaveCount(0);
    await inDialog(page, "Close").click();
    await button(page, "Use this server").click();
    await expect(dialog(page).getByRole("checkbox")).toHaveCount(1);
    expect(commandsOf(api)).toEqual([]);
  });

  test("shows what is left if it was chosen but didn't start", async ({ page, api }) => {
    const { provisioning } = api.directory;
    provisioning.get("Mail").designation!.replica = OTHER_SERVER;
    await openTab(page, MAIL, "Advanced");
    await button(page, "Use this server").click();
    await dialog(page).getByRole("checkbox").check();
    // The first request works, and the second one doesn't.
    await page.route("**/v1/scim_outbound", (route) =>
      "activate" in route.request().postDataJSON().command
        ? json("writer_unavailable")(route)
        : route.fallback(),
    );
    await inDialog(page, "Use this server").click();
    await expect(alert(page)).toHaveText(
      "This server doesn't send changes at all. Whoever runs it has to turn that on first.",
    );
    await inDialog(page, "Cancel").click();
    await expect(button(page, "Start this server")).toBeVisible();
  });
});

test.describe("recovery", () => {
  test.beforeEach(({ api }) => {
    const mail = api.directory.provisioning.get("Mail");
    mail.health!.recovery_required = true;
    mail.unlinked = ["jonas.berg@example.com", "test@example.com"];
    mail.health!.unresolved = 2;
  });

  test("accepts exactly what the user has seen", async ({ page, api }) => {
    await page.goto(pathOf(MAIL));
    await expect(alert(page)).toContainText("No new accounts until you check Mail");
    await expect(main(page)).not.toContainText("Every account is up to date.");
    await button(page, "Check now").click();
    await expect(dialog(page).getByRole("listitem")).toHaveText([
      "jonas.berg@example.comNot linked to a person",
      "test@example.comNot linked to a person",
    ]);
    await expect(dialog(page)).toContainText("so it can differ from what was just read.");
    await inDialog(page, "Accept").click();
    await expect(dialog(page).getByRole("alert")).toHaveText([
      "Confirm this first.",
      "Confirm this first.",
    ]);
    await checkAccessibility(page);
    for (const checkbox of await dialog(page).getByRole("checkbox").all()) {
      await checkbox.press("Space");
    }
    await inDialog(page, "Accept").click();
    await expect(toast(page, "Accepted")).toBeVisible();
    await expect(alert(page)).toHaveCount(0);
    await expect(main(page)).toContainText("Every account is up to date.");
    const { revision, designation } = MAIL;
    const generation = designation!.generation;
    expect(commandsOf(api)).toEqual([
      { review_recovery: { revision, generation } },
      {
        finish_recovery: {
          review: {
            destination: MAIL.destination,
            revision,
            generation,
            evidence: "synthetic-evidence",
            unresolved: 2,
          },
          previous_writer_isolated: true,
          inflight_work_accounted_for: true,
        },
      },
    ]);
  });

  for (const status of [403, 409]) {
    test(`isn't accepted after an answer of ${status}`, async ({ page, api }) => {
      await page.goto(pathOf(MAIL));
      await button(page, "Check now").click();
      await dialog(page).getByRole("checkbox").first().check();
      await dialog(page).getByRole("checkbox").last().check();
      api.directory.provisioning.answers.push(json("synthetic", status));
      await inDialog(page, "Accept").click();
      await expect(dialog(page).getByRole("alert")).toHaveText(
        status === 403
          ? "You don't have permission to do all of this. Nothing was changed."
          : "Somebody else changed this meanwhile. Check it, then try again.",
      );
      await expect(toast(page, "Accepted")).toHaveCount(0);
      expect(api.directory.provisioning.get("Mail").health!.recovery_required).toBe(true);
    });
  }

  test("asks for confirmation again if the accounts changed", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    await page.goto(pathOf(MAIL));
    await button(page, "Check now").click();
    const boxes = dialog(page).getByRole("checkbox");
    await boxes.first().check();
    mail.revision = OLD_RULE;
    api.directory.provisioning.answers.push(
      json({
        recovery_review: {
          destination: MAIL.destination,
          revision: OLD_RULE,
          generation: MAIL.designation!.generation,
          evidence: "other-evidence",
          unresolved: 2,
        },
      }),
    );
    await reload(page);
    await expect(boxes.first()).not.toBeChecked();
    expect(commandsOf(api)).toHaveLength(2);
  });

  test("happens only on the server that sends the changes", async ({ page, api }) => {
    api.directory.provisioning.answers.push(json({ writer_blocked: "not_designated" }));
    await page.goto(pathOf(MAIL));
    await button(page, "Check now").click();
    await expect(dialog(page)).toContainText(
      "Another server sends the changes. Open this page there.",
    );
    await expect(dialog(page).getByRole("checkbox")).toHaveCount(0);
    await expect(inDialog(page, "Accept")).toBeDisabled();
    expect(commandsOf(api)).toHaveLength(1);
  });
});

test.describe("permission", () => {
  test("is only known once editing is unlocked", async ({ page, api }) => {
    api.lock();
    api.directory.provisioning.access.configure = false;
    await page.goto(pathOf(MAIL));
    await button(page, "Pause").click();
    const unlocking = dialog(page, "Unlock editing");
    await unlocking.getByLabel("Password").fill(PASSWORD);
    await unlocking.getByLabel("Authenticator code").fill(CODE);
    await unlocking.getByRole("button", { name: "Unlock", exact: true }).click();
    await expect(toast(page, "You don't have permission to do this.")).toBeVisible();
    await expect(button(page, "Pause")).toHaveCount(0);
    await expect(dialog(page)).toHaveCount(0);
    expect(commandsOf(api)).toEqual([]);
  });

  test("is asked for again if editing locks meanwhile", async ({ page, api }) => {
    await page.goto(RULE_PATH);
    await button(page, "Remove staff").click();
    await expect(dialog(page).getByRole("listitem")).toHaveCount(1);
    api.lock();
    await reload(page);
    await expect(dialog(page)).toContainText("Editing has locked again. Unlock, then try again.");
    await inDialog(page, "Remove").click();
    await expect(dialog(page, "Unlock editing")).toBeVisible();
    expect(commandsOf(api)).toEqual([]);
  });

  test("a session that ended interrupts everything", async ({ page, api }) => {
    await page.goto(pathOf(READY));
    await button(page, "Turn on").click();
    await expect(dialog(page).getByRole("listitem")).toHaveCount(2);
    api.directory.provisioning.answers.push(json("sessionexpired", 401));
    api.session = json({ state: "expired" });
    await inDialog(page, "Turn on").click();
    await expect(page.getByRole("heading", { name: "Your session has ended" })).toBeVisible();
    await expect(toast(page, "Turned on")).toHaveCount(0);
  });
});

test("a change that fails is not made later", async ({ page, api }) => {
  await page.goto(pathOf(MAIL));
  await button(page, "Pause").click();
  await page.context().setOffline(true);
  api.directory.provisioning.answers.push(unreachable);
  await inDialog(page, "Pause").click();
  await expect(dialog(page).getByRole("alert")).toBeVisible();
  await page.context().setOffline(false);
  await reload(page);
  await expect(dialog(page).getByRole("alert")).toBeVisible();
  expect(commandsOf(api)).toHaveLength(1);
  expect(api.directory.provisioning.get("Mail").paused).toBe(false);
});

test.describe("allowed domains", () => {
  const openEditor = async (page: Page) => {
    await openTab(page, MAIL, "Connection");
    await button(page, "Change allowed domains").click();
  };
  const next = async (page: Page, domains: string) => {
    await field(page, "Allowed domains").fill(domains);
    await inDialog(page, "Continue").click();
  };
  const review = (page: Page) => dialog(page, "Change the allowed domains?");
  const impact = (who: string, more: Partial<DomainImpact> = {}): DomainImpact => ({
    assignment: crypto.randomUUID(),
    person: who,
    rule: STAFF_RULE,
    before_issues: [],
    after_issues: [],
    before_alias_additions: 0,
    after_alias_additions: 1,
    possible_alias_removals: 0,
    ...more,
  });
  const NEW_LIST = "example.com, example.org, new.test";

  test("shows who a change is about before it is made", async ({ page, api }) => {
    const { provisioning } = api.directory;
    const mail = provisioning.get("Mail");
    const policy = { ...MANAGED, allowed_domains: ["example.com", "EXAMPLE.org", "old.test"] };
    mail.policy = policy;
    provisioning.domainAssignments = [
      impact(CAROL.id, { possible_alias_removals: 2 }),
      impact(DAVE.id, { after_issues: ["DomainConflict"] }),
    ];
    await openEditor(page);
    await expect(field(page, "Allowed domains")).toBeFocused();
    await expect(field(page, "Allowed domains")).toHaveValue("example.com, EXAMPLE.org, old.test");
    await checkAccessibility(page);
    for (const [domains, problem] of [
      ["", "Enter at least one domain."],
      ["example.com, https://invalid.test/", "Enter domains such as example.com."],
      ["example.org, example.com, OLD.TEST", "Change the list first."],
    ] as const) {
      await next(page, domains);
      await expect(alert(page)).toHaveText(problem);
      await expect(field(page, "Allowed domains")).toBeFocused();
    }
    await next(page, "EXAMPLE.ORG, new.test, example.com, new.test");
    await expect(review(page)).toContainText("This also changes 2 accounts in Mail right away.");
    // Nothing that the user can press without looking has the focus.
    await expect(review(page)).toBeFocused();
    await expect(review(page)).toContainText("Addednew.testRemovedold.test2 accounts");
    await expect(review(page).getByRole("listitem")).toHaveText([
      /^Dave Smithdave\. Rule Staff\. .+Needs attention$/,
      "Carol Jonescarol. Rule Staff. They get 1 more extra address. They can lose 2 extra addresses that were sent before.",
    ]);
    await checkAccessibility(page);
    expect(commandsOf(api)).toEqual([]);
    expect(mail.policy).toEqual(policy);
    const details = Promise.withResolvers<void>();
    await page.route(`**/v1/scim_outbound/${MAIL.destination}/_query`, async (route) => {
      if (route.request().postDataJSON() === "details") {
        await details.promise;
      }
      await route.fallback();
    });
    try {
      await inDialog(page, "Change").click();
      await expect(page.locator("main")).toContainText(
        "Allowed domainsexample.com, example.org, new.test",
      );
      await expect(review(page)).toBeVisible();
      await expect(review(page)).not.toContainText("Somebody changed this after you opened it.");
      await expect(review(page)).not.toContainText("These are the allowed domains now.");
    } finally {
      details.resolve();
    }
    await expect(dialog(page)).toHaveCount(0);
    await expect(toast(page, "Saved")).toBeVisible();
    await expect(button(page, "Change allowed domains")).toBeFocused();
    const change = {
      revision: MAIL.revision,
      allowed_domains: ["example.com", "example.org", "new.test"],
    };
    expect(commandsOf(api)).toEqual([
      {
        apply_allowed_domains: {
          review: {
            actor: ALICE.uuid,
            destination: MAIL.destination,
            change,
            previous_domains: policy.allowed_domains,
            blocked_removals: {},
            assignments: provisioning.domainAssignments,
            evidence: "synthetic-domain-review",
          },
        },
      },
    ]);
    expect(mail.policy).toEqual({ ...policy, allowed_domains: change.allowed_domains });
  });

  test("says that nobody's account changes", async ({ page, api }) => {
    await openEditor(page);
    await next(page, NEW_LIST);
    await expect(review(page)).toContainText(
      "No account in Mail changes. A new domain is used once a rule has it.",
    );
    await expect(review(page).getByRole("listitem")).toHaveCount(0);
    // The user can go back and forth without losing the list.
    await inDialog(page, "Back").click();
    await expect(field(page, "Allowed domains")).toBeFocused();
    await expect(field(page, "Allowed domains")).toHaveValue(NEW_LIST);
    api.directory.provisioning.get("Mail").paused = true;
    api.directory.provisioning.domainAssignments = [impact(CAROL.id)];
    await reload(page);
    await field(page, "Allowed domains").press("Enter");
    await expect(review(page)).toContainText(
      "This also changes 1 account in Mail once changes are sent.",
    );
    await expect(review(page)).not.toContainText("The people changed since you opened this.");
    expect(commandsOf(api)).toEqual([]);
  });

  test("shows many people a few at a time", async ({ page, api }) => {
    const { entries, provisioning } = api.directory;
    const people = Array.from({ length: 25 }, (_, index) =>
      person(100 + index, `person${index}`, `Person ${index}`),
    );
    entries.push(...people);
    provisioning.domainAssignments = people.map(({ id }, index) =>
      impact(id, index === 24 ? { after_issues: ["DomainConflict"] } : {}),
    );
    const asked: string[] = [];
    page.on("request", (request) => asked.push(decodeURIComponent(request.url())));
    await openEditor(page);
    await next(page, NEW_LIST);
    const rows = review(page).getByRole("listitem");
    await expect(rows).toHaveCount(10);
    await expect(rows.first()).toContainText("Person 24");
    await expect(rows.first()).toContainText("Needs attention");
    await expect(review(page)).toContainText("10 of 25");
    await expect(rows.nth(9)).toContainText("Person 8");
    expect(asked.filter((url) => url.includes(people[9]!.id))).toEqual([]);
    await checkAccessibility(page);
    await inDialog(page, "Show more").click();
    await expect(rows).toHaveCount(20);
    await expect(rows.nth(10)).toBeFocused();
    await expect(rows.nth(10)).toContainText("Person 9");
    await inDialog(page, "Show more").click();
    await expect(rows).toHaveCount(25);
    await expect(inDialog(page, "Show more")).toHaveCount(0);
    await page.setViewportSize({ width: 320, height: 640 });
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    ).toBe(true);
  });

  test("says why a domain has to stay", async ({ page, api }) => {
    api.directory.provisioning.blockedDomainRemovals = {
      "example.com": [STAFF_RULE],
      "example.org": [STAFF_RULE],
    };
    await openEditor(page);
    await next(page, "new.test");
    await expect(review(page)).toContainText(
      "These domains are still in use, so they have to stay allowed. Go back and include them.",
    );
    await expect(review(page).getByRole("listitem")).toHaveText([
      /^example\.comThe rule Staff uses it\./,
      /^example\.orgThe rule Staff uses it\./,
    ]);
    await expect(inDialog(page, "Change")).toHaveCount(0);
    await expect(inDialog(page, "Back")).toBeFocused();
    await checkAccessibility(page);
    api.directory.provisioning.get("Mail").rules[STAFF_RULE]!.retired = true;
    api.directory.provisioning.blockedDomainRemovals = { "example.org": [] };
    await inDialog(page, "Back").click();
    await expect(field(page, "Allowed domains")).toHaveValue("new.test");
    await expect(field(page, "Allowed domains")).toBeFocused();
    await reload(page);
    await next(page, "example.com");
    await expect(review(page)).toContainText("This domain is still in use");
    await expect(review(page).getByRole("listitem")).toHaveText([
      "example.orgAn account has or had an address in it, so it has to stay.",
    ]);
    expect(commandsOf(api)).toEqual([]);
  });

  test("can allow every domain, and limit them again", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    mail.policy = { ...MANAGED, email_mode: "contacts", allowed_domains: [] };
    await openEditor(page);
    await next(page, "example.com");
    await expect(review(page)).toContainText(
      "Until now every domain was allowed. From then on only these are: example.com.",
    );
    await expect(review(page)).toContainText("No account in Mail changes.");
    await expect(review(page)).not.toContainText("A new domain is used");
    await inDialog(page, "Change").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(mail.policy).toMatchObject({ allowed_domains: ["example.com"] });
    await button(page, "Change allowed domains").click();
    await next(page, "");
    await expect(review(page)).toContainText("Every domain is allowed from then on.");
    await inDialog(page, "Change").click();
    await expect(main(page)).toContainText("Allowed domainsAll");
  });

  test("is only offered to somebody who can do it", async ({ page, api }) => {
    const { provisioning } = api.directory;
    provisioning.access.allowed_domains = false;
    await openTab(page, MAIL, "Connection");
    await expect(button(page, "Edit")).toBeVisible();
    await expect(button(page, "Change allowed domains")).toHaveCount(0);
    provisioning.access.allowed_domains = true;
    await reload(page);
    await button(page, "Change allowed domains").click();
    await next(page, NEW_LIST);
    await expect(inDialog(page, "Change")).toBeEnabled();
    // Somebody whom the user can't see gets an account meanwhile.
    provisioning.hasHidden = true;
    await inDialog(page, "Change").click();
    await expect(review(page)).toContainText(
      "You can't see everybody that this could change. Ask somebody who can to do this.",
    );
    await expect(inDialog(page, "Change")).toHaveCount(0);
    await expect(inDialog(page, "Back")).toHaveCount(0);
    await expect(inDialog(page, "Close")).toBeFocused();
    await checkAccessibility(page);
    expect(commandsOf(api)).toHaveLength(1);
    expect(provisioning.get("Mail").policy).toEqual(MANAGED);
  });

  test("ends when somebody takes away the permission", async ({ page, api }) => {
    const { provisioning } = api.directory;
    await openEditor(page);
    await next(page, NEW_LIST);
    await expect(inDialog(page, "Change")).toBeEnabled();
    provisioning.access.allowed_domains = false;
    await reload(page);
    await expect(alert(page)).toHaveText(
      "You don't have permission to do all of this. Nothing was changed.",
    );
    await expect(inDialog(page, "Change")).toHaveCount(0);
    await expect(inDialog(page, "Close")).toBeFocused();
    expect(commandsOf(api)).toEqual([]);
  });

  test("says so if the permission is gone when the server checks it", async ({ page, api }) => {
    await openEditor(page);
    api.directory.provisioning.access.allowed_domains = false;
    await next(page, NEW_LIST);
    await expect(alert(page)).toHaveText(
      "You don't have permission to do all of this. Nothing was changed.",
    );
    await expect(inDialog(page, "Change")).toHaveCount(0);
    await expect(inDialog(page, "Close")).toBeFocused();
    expect(commandsOf(api)).toEqual([]);
  });

  test("keeps a domain that the server accepted in another way", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    mail.policy = { ...MANAGED, allowed_domains: ["example.com", "intranet"] };
    await openEditor(page);
    await next(page, "example.com, intranet, other");
    await expect(field(page, "Allowed domains")).toHaveAttribute("aria-invalid", "true");
    await next(page, "example.com, intranet, new.test");
    await expect(review(page)).toContainText("Addednew.test");
    expect(commandsOf(api)).toEqual([]);
  });

  test("keeps the list if editing locks before the server has checked it", async ({
    page,
    api,
  }) => {
    await openEditor(page);
    // The client only finds out when the server refuses.
    api.lock();
    await next(page, NEW_LIST);
    await expect(dialog(page)).toContainText("Editing has locked again.");
    await expect(review(page)).not.toContainText("You can't see everybody");
    await inDialog(page, "Change").click();
    const unlocking = dialog(page, "Unlock editing");
    await unlocking.getByLabel("Password").fill(PASSWORD);
    await unlocking.getByLabel("Authenticator code").fill(CODE);
    await unlocking.getByRole("button", { name: "Unlock", exact: true }).click();
    await expect(unlocking).toHaveCount(0);
    await expect(review(page)).toContainText("Addednew.test");
    expect(commandsOf(api)).toEqual([]);
    await inDialog(page, "Change").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(commandsOf(api)).toHaveLength(1);
  });

  test("says what to do if the domains can't be limited", async ({ page, api }) => {
    const { provisioning } = api.directory;
    await openEditor(page);
    const reasons: [AllowedDomainsBlock, string][] = [
      ["not_designated", "Choose the server that sends the changes to Mail first."],
      ["designated_elsewhere", "Another server sends the changes. Open this page there."],
      [
        "recovery_required",
        "Somebody has to check the accounts in Mail first. The overview offers this once Mail is on and nothing else is wrong.",
      ],
      [
        { unlinked_accounts: 2 },
        "Nobody here is linked to 2 accounts in Mail. Check them there first.",
      ],
      ["incomplete_addresses", "Mail doesn't say which addresses each account has."],
      [
        { dynamic_domains: [STAFF_RULE] },
        "The rule Staff takes the domain from a value of each person. Give it a fixed domain, or retire it first.",
      ],
    ];
    for (const [block, text] of reasons) {
      provisioning.domainsBlock = block;
      await next(page, "example.com");
      await expect(alert(page)).toHaveText(`The domains can't be limited right now. ${text}`);
      await expect(inDialog(page, "Change")).toHaveCount(0);
      await expect(inDialog(page, "Back")).toBeFocused();
      await inDialog(page, "Back").click();
    }
    await inDialog(page, "Continue").click();
    await expect(alert(page)).toBeVisible();
    await checkAccessibility(page);
    provisioning.domainsBlock = null;
    await inDialog(page, "Back").click();
    await inDialog(page, "Continue").click();
    await expect(inDialog(page, "Change")).toBeEnabled();
    expect(commandsOf(api)).toEqual([]);
  });

  test("shows the people again if they changed", async ({ page, api }) => {
    const { provisioning } = api.directory;
    await openEditor(page);
    await next(page, NEW_LIST);
    await expect(inDialog(page, "Change")).toBeEnabled();
    provisioning.domainAssignments = [impact(CAROL.id)];
    await inDialog(page, "Change").click();
    await expect(review(page)).toContainText("The people changed since you opened this.");
    await expect(review(page).getByRole("listitem")).toHaveCount(1);
    // Holding Enter doesn't confirm what the user hasn't seen.
    await expect(review(page)).toBeFocused();
    expect(provisioning.get("Mail").policy).toEqual(MANAGED);
    // Another list is something new, which the user hasn't seen before.
    await inDialog(page, "Back").click();
    await next(page, `${NEW_LIST}, more.test`);
    await expect(review(page).getByRole("listitem")).toHaveCount(1);
    await expect(alert(page)).toHaveCount(0);
    await inDialog(page, "Change").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(commandsOf(api)).toHaveLength(2);
  });

  test("begins again if somebody else changed the domains", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    await openEditor(page);
    await next(page, NEW_LIST);
    await expect(inDialog(page, "Change")).toBeEnabled();
    mail.revision = OLD_RULE;
    mail.policy = { ...MANAGED, allowed_domains: ["example.com", "other.test"] };
    await reload(page);
    await expect(alert(page)).toHaveText(
      "Somebody changed this after you opened it. Close this and look at it again.",
    );
    await expect(inDialog(page, "Change")).toHaveCount(0);
    await expect(inDialog(page, "Close")).toBeFocused();
    await inDialog(page, "Close").click();
    await button(page, "Change allowed domains").click();
    await expect(field(page, "Allowed domains")).toHaveValue("example.com, other.test");
    expect(commandsOf(api)).toEqual([]);
  });

  test("says if the server didn't confirm the change", async ({ page, api }) => {
    const mail = api.directory.provisioning.get("Mail");
    await openEditor(page);
    await next(page, NEW_LIST);
    await expect(inDialog(page, "Change")).toBeEnabled();
    let isMade = false;
    await page.route("**/v1/scim_outbound", (route) => {
      if (isMade) {
        mail.revision = OLD_RULE;
        mail.policy = { ...MANAGED, allowed_domains: ["example.com", "example.org", "new.test"] };
      }
      return route.abort();
    });
    await inDialog(page, "Change").click();
    await expect(alert(page)).toHaveText(
      "The server didn't confirm this. Check the allowed domains before you try again.",
    );
    // Holding Enter doesn't try again.
    await expect(review(page)).toBeFocused();
    await expect(inDialog(page, "Change")).toBeEnabled();
    await checkAccessibility(page);
    isMade = true;
    await inDialog(page, "Change").click();
    await expect(review(page)).toContainText(
      "These are the allowed domains now: example.com, example.org, new.test.",
    );
    await expect(alert(page)).toHaveCount(0);
    await expect(inDialog(page, "Close")).toBeFocused();
    await expect(inDialog(page, "Change")).toHaveCount(0);
    await inDialog(page, "Close").click();
    await expect(main(page)).toContainText("Allowed domainsexample.com, example.org, new.test");
  });

  test("keeps the list while editing is unlocked again", async ({ page, api }) => {
    await openEditor(page);
    await field(page, "Allowed domains").fill(NEW_LIST);
    const unlock = async (action: string) => {
      api.lock();
      await reload(page);
      await expect(dialog(page)).toContainText("Editing has locked again.");
      await inDialog(page, action).click();
      const unlocking = dialog(page, "Unlock editing");
      await unlocking.getByLabel("Password").fill(PASSWORD);
      await unlocking.getByLabel("Authenticator code").fill(CODE);
      await unlocking.getByRole("button", { name: "Unlock", exact: true }).click();
      await expect(unlocking).toHaveCount(0);
    };
    await unlock("Continue");
    await expect(field(page, "Allowed domains")).toHaveValue(NEW_LIST);
    await inDialog(page, "Continue").click();
    await expect(inDialog(page, "Change")).toBeEnabled();
    await unlock("Change");
    // The user confirms it again.
    await expect(inDialog(page, "Change")).toBeEnabled();
    expect(commandsOf(api)).toEqual([]);
    await inDialog(page, "Change").click();
    await expect(dialog(page)).toHaveCount(0);
    expect(commandsOf(api)).toHaveLength(1);
  });
});

test("a destination that is missing or hidden can't be told apart", async ({ page, api }) => {
  await page.goto("/ui/provisioning/nonsense");
  await expect(heading(page)).toHaveText("Destination not found");
  expect(api.directory.provisioning.queries).toEqual([]);
  await page.goto(`/ui/provisioning/${OLD_RULE}`);
  await expect(heading(page)).toHaveText("Destination not found");
});

test("a destination without a name or reports, that allows no domains", async ({ page, api }) => {
  const { provisioning } = api.directory;
  const older = destination(15, "Old", {
    name: null,
    policy: { ...MANAGED, allowed_domains: [] },
    health: null,
    rules: { [STAFF_RULE]: rule({ name: "Staff", primary: { Template: "{name}@example.com" } }) },
  });
  provisioning.administer(older);
  provisioning.queryAnswers["details"] = json("invalidvaluestate", 400);
  await page.goto(pathOf(older));
  await expect(heading(page)).toHaveText(older.destination);
  await expect(main(page)).toContainText("Last full checkNot yet");
  await tab(page, "Connection").click();
  await expect(main(page)).toContainText("Allowed domainsNone");
  await expect(main(page)).toContainText("Extra addressesManaged here");
  await page.goto(`${pathOf(older)}/rules/${STAFF_RULE}`);
  await button(page, "Edit").click();
  await button(page, "Save").click();
  await expect(main(page)).toContainText("This destination allows no domains");
  expect(commandsOf(api)).toEqual([]);
});

for (const colorScheme of ["light", "dark"] as const) {
  test(`fits and is readable in the ${colorScheme} theme`, async ({ page, api }) => {
    await page.emulateMedia({ colorScheme });
    const mail = api.directory.provisioning.get("Mail");
    mail.health!.failure = { reason: "credential_rejected", since: 1, quarantined_until: null };
    await page.goto(pathOf(MAIL));
    await expect(alert(page)).toBeVisible();
    await checkAccessibility(page);
    await tab(page, "Connection").click();
    await expect(page.getByText("Refused", { exact: true })).toBeVisible();
    await checkAccessibility(page);
    await page.goto(RULE_PATH);
    await expect(link(page, "staff")).toBeVisible();
    await checkAccessibility(page);
  });

  test(`shows who needs attention in the ${colorScheme} theme`, async ({ page, api }) => {
    await page.emulateMedia({ colorScheme });
    holdPeople(api, 12);
    api.directory.provisioning.get("Mail").hiddenHeld = 2;
    await page.goto(pathOf(MAIL));
    await main(page)
      .getByRole("button", { name: /^Show people/ })
      .click();
    await expect(main(page)).toContainText("10 of 12");
    await checkAccessibility(page);
    await button(page, "Show more").click();
    await expect(main(page)).toContainText("Held 11");
    await expect(main(page)).not.toContainText("of 12");
    await expect(button(page, "Show more")).toHaveCount(0);
  });
}
