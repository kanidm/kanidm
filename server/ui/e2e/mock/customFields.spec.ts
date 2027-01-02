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
  BADGE,
  CAROL,
  DIET,
  EVERYBODY,
  EYE_COLOUR,
  JOB_TITLE,
  STAFF,
  customField,
  group,
} from "./directory.ts";

/** The user can do everything with custom fields, and has unlocked editing. */
const test = base.extend<{ admin: void }>({
  admin: [
    async ({ api }, use) => {
      api.directory.administer();
      api.directory.customFields.administer();
      api.unlock();
      await use();
    },
    { auto: true },
  ],
});

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const link = (page: Page, name: string) => page.getByRole("link", { name, exact: true });
const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const options = (page: Page, name: string) => field(page, name).getByRole("option");
const selected = (page: Page, name: string) =>
  field(page, name).getByRole("option", { selected: true });
const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const main = (page: Page) => page.getByRole("main");
const alert = (page: Page) => page.getByRole("alert");
const dialog = (page: Page, name?: string) => page.getByRole("dialog", name ? { name } : {});
const search = (page: Page) => page.getByRole("searchbox");
const rows = (page: Page) => page.getByRole("rowheader").getByRole("link");
const terms = (page: Page) => page.getByRole("term");
const details = (page: Page) => page.getByRole("definition");
const toast = (page: Page, text: string) =>
  page.getByRole("status").filter({ hasText: new RegExp(`^${text}$`) });

const PATH = `/ui/custom-fields/${JOB_TITLE.name}`;
const API = "/scim/v1/PersonField";
const WHO = "Who can see and change it";
const OWN = "On people's own profiles";
const UPGRADE =
  "If you have more than one server, upgrade them all first. A server with an older version stops receiving changes until you upgrade it.";
const WRONG_NAME =
  "Start with ext_ and a letter. Use only lowercase letters, numbers and underscores.";

/** Everybody can read the labels, but few can do more. */
function asPerson({ directory: { customFields } }: MockApi) {
  customFields.permissions = { canRead: false, canPublish: false, canGrant: false };
}

async function unlock(page: Page) {
  const unlocking = dialog(page, "Unlock editing");
  await unlocking.getByLabel("Password").fill(PASSWORD);
  await unlocking.getByLabel("Authenticator code").fill(CODE);
  await unlocking.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(unlocking).toHaveCount(0);
}

test.describe("list", () => {
  test("shows who has access", async ({ page }) => {
    await page.goto("/ui/");
    const navigation = page.getByRole("navigation", { name: "Main menu" }).getByRole("link");
    await expect(navigation.last()).toHaveText("Custom fields");
    await navigation.last().click();
    await expect(page).toHaveURL("/ui/custom-fields");
    await expect(heading(page)).toHaveText("Custom fields");
    await expect(heading(page)).toBeFocused();
    await expect(page).toHaveTitle("Custom fields – \u2068Example\u2069");
    await expect(main(page)).toContainText("Extra details to keep about people.");
    await expect(page.getByRole("columnheader")).toHaveText(["Name", WHO, "On their own profile"]);
    // By what shows as the link, which is not always the name.
    await expect(page.getByRole("row")).toHaveText([
      /^Name/,
      "Dietary needsext_dietstaffCan change",
      "ext_eye_colourNobody, and other access rulesHidden",
      "Job titleext_job_titlestaffShown",
      "Work passext_badgestaffHidden",
    ]);
    await expect(button(page, "New field")).toBeVisible();

    await link(page, "Job title").click();
    await expect(page).toHaveURL(PATH);
    await expect(heading(page)).toHaveText("Job title");
    await expect(page.getByRole("banner")).toContainText("Custom fields / Job title");
    await page.getByRole("banner").getByRole("link", { name: "Custom fields" }).click();
    await expect(heading(page)).toHaveText("Custom fields");
  });

  test("search", async ({ page }) => {
    await page.goto("/ui/custom-fields");
    await expect(search(page)).toHaveAttribute("placeholder", "Label or name");
    for (const [text, found] of [
      ["TITLE", ["Job title"]],
      ["ext_di", ["Dietary needs"]],
      [" eye ", ["ext_eye_colour"]],
      ["ext_", ["Dietary needs", "ext_eye_colour", "Job title", "Work pass"]],
    ] as const) {
      await search(page).fill(text);
      await expect(rows(page)).toHaveText(found);
    }
    // The address can be seen by others.
    await expect(page).toHaveURL("/ui/custom-fields");

    await search(page).fill("pass");
    await expect(rows(page)).toHaveText(["Work pass"]);
    await rows(page).click();
    await expect(heading(page)).toHaveText("Work pass");
    await page.goBack();
    await expect(search(page)).toHaveValue("pass");
    await expect(rows(page)).toHaveText(["Work pass"]);

    // This is not what the search covers.
    await search(page).fill("staff");
    await expect(main(page)).toContainText('Nothing here matches "staff".');
    await button(page, "Clear search").click();
    await expect(rows(page)).toHaveCount(4);
  });

  test("without access to some or all rules", async ({ page, api }) => {
    const { customFields } = api.directory;
    Object.assign(customFields.fields[0] ?? {}, { hasHiddenRule: true });
    await page.goto("/ui/custom-fields");
    await expect(page.getByRole("columnheader")).toHaveCount(3);
    await expect(page.getByRole("row").last()).not.toContainText("Nobody");
    await expect(page.getByRole("row").last()).not.toContainText("Hidden");

    customFields.permissions.canGrant = false;
    await page.reload();
    await expect(page.getByRole("columnheader")).toHaveText(["Name"]);
    await expect(rows(page)).toHaveCount(4);
    await expect(button(page, "New field")).toHaveCount(0);
  });

  for (const [state, text] of [
    ["elsewhere", "Fields can only be added and relabelled on idm-primary.example.com."],
    [
      "paused",
      "Fields can't be added or relabelled yet, because this server was restored from a backup. Whoever runs it first has to resume this with kanidmd resume-schema-publication.",
    ],
  ] as const) {
    test(`publication is ${state}`, async ({ page, api }) => {
      const { customFields } = api.directory;
      customFields.state = state;
      const more = "You can still change who sees them here.";
      await page.goto("/ui/custom-fields");
      await expect(rows(page)).toHaveCount(4);
      await expect(page.getByText(`${text} ${more}`, { exact: true })).toBeVisible();
      await expect(button(page, "New field")).toHaveCount(0);

      customFields.permissions.canGrant = false;
      await page.reload();
      await expect(page.getByText(text, { exact: true })).toBeVisible();
      await expect(main(page)).not.toContainText(more);
    });
  }

  test("nobody has configured publication", async ({ page, api }) => {
    const { customFields } = api.directory;
    const text =
      "Whoever runs the server first has to choose which server manages them, with schema_manifest_publisher in its configuration.";
    customFields.state = "unset";
    await page.goto("/ui/custom-fields");
    await expect(rows(page)).toHaveCount(4);
    await expect(page.getByText(text, { exact: true })).toBeVisible();
    await expect(main(page)).not.toContainText("Custom fields aren't set up");
    await expect(button(page, "New field")).toHaveCount(0);

    customFields.fields = [];
    await page.reload();
    await expect(main(page)).toContainText("Custom fields aren't set up");
    await expect(page.getByText(text, { exact: true })).toHaveCount(1);
    await expect(main(page)).not.toContainText("No custom fields yet");
    await expect(button(page, "New field")).toHaveCount(0);
  });

  test("as many fields as possible", async ({ page, api }) => {
    const { customFields } = api.directory;
    const text = "There are 64 fields, which is the most that a server can have.";
    for (let number = 100; customFields.fields.length < 63; number += 1) {
      customFields.fields.push(customField(number, `ext_field${number}`));
    }
    await page.goto("/ui/custom-fields");
    // There are no pages.
    await expect(rows(page)).toHaveCount(63);
    await expect(button(page, "New field")).toBeVisible();
    await expect(main(page)).not.toContainText(text);

    customFields.fields.push(customField(200, "ext_last"));
    await page.reload();
    await expect(rows(page)).toHaveCount(64);
    await expect(page.getByText(text, { exact: true })).toBeVisible();
    await expect(button(page, "New field")).toHaveCount(0);
  });

  test("no list", async ({ page, api }) => {
    const { customFields } = api.directory;
    customFields.fields = [];
    await page.goto("/ui/custom-fields");
    await expect(main(page)).toContainText("No custom fields yet");
    await expect(main(page)).toContainText("They'll be listed here once you add some.");
    await expect(button(page, "New field")).toBeVisible();

    customFields.list = json("databaseerror", 500);
    await page.reload();
    await expect(alert(page)).toContainText("Couldn't load custom fields");
    await expect(button(page, "New field")).toHaveCount(0);
    customFields.list = unreachable;
    await page.reload();
    await expect(alert(page)).toContainText("The server didn't respond. Nothing has been changed.");
    customFields.list = null;
    customFields.fields = [JOB_TITLE];
    await button(page, "Try again").click();
    await expect(rows(page)).toHaveText(["Job title"]);
  });

  test("what the user can't do", async ({ page, api }) => {
    const { customFields } = api.directory;
    customFields.permissions.canPublish = false;
    await page.goto("/ui/custom-fields");
    await expect(rows(page)).toHaveCount(4);
    await expect(button(page, "New field")).toHaveCount(0);

    asPerson(api);
    await page.reload();
    await expect(main(page)).toContainText("You can't view custom fields");
    await expect(rows(page)).toHaveCount(0);
    await expect(link(page, "Custom fields")).toHaveCount(0);
    await expect(link(page, "People")).toBeVisible();
  });
});

test.describe("new field", () => {
  const open = async (page: Page) => {
    await page.goto("/ui/custom-fields");
    await button(page, "New field").click();
    await expect(dialog(page, "New custom field")).toBeVisible();
    // The groups load when the dialog opens.
    await expect(options(page, WHO)).not.toHaveCount(1);
  };
  const fill = async (page: Page) => {
    await field(page, "Label").fill("Desk");
    await field(page, WHO).selectOption("staff");
  };

  test("is added", async ({ page, api }) => {
    await open(page);
    await expect(dialog(page)).toHaveAccessibleDescription(
      "Adds a text field to every person. It can't be removed later, and its name can't change.",
    );
    await expect(field(page, "Label")).toBeFocused();
    for (const [name, hint] of [
      ["Label", "What people see. You can change it later."],
      ["Name", "What applications and scripts use."],
      [WHO, "The members of the group also need permission to see people."],
    ] as const) {
      await expect(field(page, name)).toHaveAccessibleDescription(hint);
    }
    await expect(selected(page, WHO)).toHaveText("Choose a group");
    await expect(selected(page, OWN)).toHaveText("Hidden");
    await expect(options(page, OWN)).toHaveText([
      "Hidden",
      "Shown",
      "Shown, and they can change it",
    ]);

    await button(page, "Add field").click();
    await expect(alert(page)).toHaveText(["Enter a label.", WRONG_NAME, "Choose a group."]);
    await expect(field(page, "Label")).toBeFocused();
    await field(page, "Label").fill(" Desk ");
    await button(page, "Add field").click();
    await expect(alert(page)).toHaveText("Choose a group.");
    await expect(field(page, WHO)).toBeFocused();
    await expect(field(page, WHO)).toHaveAccessibleDescription(/Choose a group\./);
    expect(api.directory.changes).toEqual([]);

    await field(page, WHO).selectOption("staff");
    await field(page, OWN).selectOption("Shown, and they can change it");
    await button(page, "Add field").click();
    await expect(toast(page, "Added")).toBeVisible();
    await expect(page).toHaveURL("/ui/custom-fields/ext_desk");
    await expect(heading(page)).toHaveText("Desk");
    await expect(heading(page)).toBeFocused();
    await expect(details(page).first()).toHaveText("Desk");
    expect(api.directory.changes).toEqual([
      [
        "POST",
        API,
        { name: "ext_desk", label: "Desk", access: { group: STAFF.id, own: "changeable" } },
      ],
    ]);
    await link(page, "Custom fields").first().click();
    await expect(rows(page)).toHaveCount(5);
    await expect(rows(page).first()).toHaveText("Desk");
  });

  test("the name follows the label until the user changes it", async ({ page, api }) => {
    await open(page);
    for (const [label, name] of [
      ["Job title", "ext_job_title"],
      ["Métier", "ext_metier"],
      [" 2nd e-mail (home)! ", "ext_nd_e_mail_home"],
      ["ＡＢ", "ext_ab"],
      ["123", ""],
      ["部門", ""],
      ["a".repeat(64), `ext_${"a".repeat(60)}`],
      [`${"a".repeat(59)} b`, `ext_${"a".repeat(59)}`],
      ["Desk", "ext_desk"],
    ] as const) {
      await field(page, "Label").fill(label);
      await expect(field(page, "Name")).toHaveValue(name);
    }
    await field(page, "Name").fill("ext_seat");
    await field(page, "Label").fill("Room");
    await expect(field(page, "Name")).toHaveValue("ext_seat");

    await field(page, WHO).selectOption("staff");
    await button(page, "Add field").click();
    await expect(page).toHaveURL("/ui/custom-fields/ext_seat");
    expect(api.directory.changes[0]?.[2]).toEqual({
      name: "ext_seat",
      label: "Room",
      access: { group: STAFF.id, own: "hidden" },
    });
  });

  test("values that can't be used", async ({ page, api }) => {
    await open(page);
    await fill(page);
    await field(page, "Label").fill("a".repeat(65));
    await button(page, "Add field").click();
    await expect(alert(page)).toHaveText("Use at most 64 characters.");
    await expect(field(page, "Label")).toBeFocused();
    await field(page, "Label").fill("a".repeat(64));
    for (const name of ["", "desk", "ext_", "ext_1st", "ext_Desk", "ext_my-desk", "ext__desk"]) {
      await field(page, "Name").fill(name);
      await button(page, "Add field").click();
      await expect(alert(page)).toHaveText(WRONG_NAME);
      await expect(field(page, "Name")).toBeFocused();
    }
    await field(page, "Name").fill(`ext_${"a".repeat(61)}`);
    await button(page, "Add field").click();
    await expect(alert(page)).toHaveText(WRONG_NAME);
    expect(api.directory.changes).toEqual([]);

    await field(page, "Name").fill(`ext_${"a".repeat(60)}`);
    await button(page, "Add field").click();
    await expect(toast(page, "Added")).toBeVisible();
  });

  test("offers every group, and those of the server last", async ({ page, api }) => {
    const more = Array.from({ length: 30 }, (_, index) => group(100 + index, `team${100 + index}`));
    api.directory.entries.push(...more, group(14, "board"));
    await open(page);
    await expect(options(page, WHO)).toHaveText([
      "Choose a group",
      "board",
      "staff",
      ...more.map(({ name }) => name),
      EVERYBODY.name,
      ADMINS.name,
    ]);
  });

  test("too many groups to list", async ({ page, api }) => {
    const more = Array.from({ length: 8 }, (_, index) => group(100 + index, `team${index}`));
    api.directory.entries.push(...more);
    api.directory.limit = 7;
    await page.goto("/ui/custom-fields");
    await button(page, "New field").click();
    const find = field(page, "Search groups");
    const status = dialog(page).getByRole("status");
    await expect(find).toHaveAccessibleDescription(
      "Too many groups to list. Search for a name instead.",
    );
    await expect(options(page, WHO)).toHaveText(["Choose a group"]);
    await checkAccessibility(page);

    await find.fill("TEAM");
    await expect(status).toHaveText("Too many matches. Enter more of the name.");
    await expect(options(page, WHO)).toHaveText(["Choose a group"]);
    await find.fill("team3");
    await expect(status).toHaveText("1 group found. Choose it below.");
    await expect(options(page, WHO)).toHaveText(["Choose a group", "team3"]);
    // This is not the end of the form.
    await find.press("Enter");
    await expect(alert(page)).toHaveCount(0);
    await field(page, WHO).selectOption("team3");

    // The choice stays, whatever the search finds.
    await find.fill("nothing");
    await expect(status).toHaveText('No groups match "nothing".');
    await expect(selected(page, WHO)).toHaveText("team3");
    await find.fill("");
    await expect(status).toBeEmpty();
    await expect(options(page, WHO)).toHaveText(["Choose a group", "team3"]);

    await field(page, "Label").fill("Desk");
    await button(page, "Add field").click();
    await expect(heading(page)).toHaveText("Desk");
    expect(api.directory.changes.at(-1)?.[2]).toMatchObject({ access: { group: more[3]?.id } });
  });

  test("groups that don't load", async ({ page, api }) => {
    api.directory.list = json("databaseerror", 500);
    await page.goto("/ui/custom-fields");
    await button(page, "New field").click();
    await expect(dialog(page).getByRole("alert")).toBeVisible();
    await field(page, "Label").fill("Desk");
    api.directory.list = null;
    await dialog(page).getByRole("button", { name: "Try again" }).click();
    await field(page, WHO).selectOption("staff");
    await expect(field(page, "Label")).toHaveValue("Desk");
    await expect(alert(page)).toHaveCount(0);
    await button(page, "Add field").click();
    await expect(heading(page)).toHaveText("Desk");
  });

  test("a name that is in use", async ({ page, api }) => {
    await open(page);
    // Somebody adds it in the meantime.
    api.directory.customFields.fields.push(customField(55, "ext_desk"));
    await fill(page);
    await button(page, "Add field").click();
    await expect(alert(page)).toHaveText("That name is already in use.");
    await expect(field(page, "Name")).toBeFocused();
    await expect(field(page, "Label")).toHaveValue("Desk");
    await expect(selected(page, WHO)).toHaveText("staff");
    await field(page, "Name").fill("ext_seat");
    await button(page, "Add field").click();
    await expect(page).toHaveURL("/ui/custom-fields/ext_seat");
    expect(api.directory.changes).toHaveLength(2);
  });

  test("a group that was deleted", async ({ page, api }) => {
    await open(page);
    await fill(page);
    api.directory.entries = api.directory.entries.filter(({ id }) => id !== STAFF.id);
    await button(page, "Add field").click();
    await expect(alert(page)).toHaveText("This group was deleted. Choose another one.");
    await expect(field(page, WHO)).toBeFocused();
    await expect(field(page, WHO)).toHaveAccessibleDescription(/This group was deleted\./);
    await expect(selected(page, WHO)).toHaveText("Choose a group");
    await expect(field(page, "Label")).toHaveValue("Desk");
    // What the dropdown shows is what counts.
    await button(page, "Add field").click();
    await expect(alert(page)).toHaveText("Choose a group.");
    expect(api.directory.changes).toHaveLength(1);
    await field(page, WHO).selectOption(ADMINS.name);
    await button(page, "Add field").click();
    await expect(heading(page)).toHaveText("Desk");
    expect(api.directory.changes.at(-1)?.[2]).toMatchObject({ access: { group: ADMINS.id } });
  });

  test("refused", async ({ page, api }) => {
    await open(page);
    await fill(page);
    for (const [answer, text] of [
      [
        json("accessdenied", 403),
        "You don't have permission to add custom fields. Nothing was added.",
      ],
      // Somebody added the last one that fits.
      [json({ schemaviolation: "corrupted" }, 400), /./],
      [json("databaseerror", 500), /operation ID/],
    ] as const) {
      api.directory.answers.push(answer);
      await button(page, "Add field").click();
      await expect(alert(page)).toHaveText(text);
      await expect(field(page, "Label")).toHaveValue("Desk");
    }
    expect(api.directory.changes).toHaveLength(3);
    await button(page, "Add field").click();
    await expect(heading(page)).toHaveText("Desk");
  });

  test("no answer", async ({ page, api }) => {
    await open(page);
    await fill(page);
    api.directory.answers.push(async (route) => {
      api.directory.customFields.fields.push(customField(55, "ext_desk", { label: "Desk" }));
      await unreachable(route);
    });
    await button(page, "Add field").click();
    await expect(alert(page)).toHaveText(
      "The server didn't confirm whether Desk was added. Check the list before you try again.",
    );
    await expect(field(page, "Label")).toHaveValue("Desk");
    // The list behind the dialog has it by now.
    await expect(page.getByText("ext_desk", { exact: true })).toBeAttached();
    expect(api.directory.changes).toHaveLength(1);
    await button(page, "Cancel").click();
    await expect(rows(page)).toHaveCount(5);
    await expect(rows(page).first()).toHaveText("Desk");
    expect(api.directory.changes).toHaveLength(1);
  });

  test("the first label", async ({ page, api }) => {
    api.directory.customFields.firstLabel = true;
    await open(page);
    await expect(dialog(page)).toHaveAccessibleDescription(
      `Adds a text field to every person. It can't be removed later, and its name can't change. ${UPGRADE}`,
    );
    await fill(page);
    await button(page, "Add field").click();
    await expect(heading(page)).toHaveText("Desk");
    await link(page, "Custom fields").first().click();
    await button(page, "New field").click();
    await expect(dialog(page)).not.toContainText("upgrade them all first");
  });

  test("after editing has locked again", async ({ page, api }) => {
    await open(page);
    await fill(page);
    api.lock();
    await button(page, "Add field").click();
    await expect(dialog(page)).toContainText("Editing has locked again. Unlock, then try again.");
    await expect(alert(page)).toHaveCount(0);
    await button(page, "Add field").click();
    await unlock(page);
    // The user has to confirm it again.
    expect(api.directory.changes).toHaveLength(1);
    await expect(field(page, "Label")).toHaveValue("Desk");
    await expect(selected(page, WHO)).toHaveText("staff");
    await button(page, "Add field").click();
    await expect(heading(page)).toHaveText("Desk");
  });

  test("with the keyboard, after unlocking", async ({ page, api }) => {
    api.lock();
    await page.goto("/ui/custom-fields");
    await button(page, "New field").press("Enter");
    await expect(dialog(page, "Unlock editing")).toBeVisible();
    await expect(dialog(page, "New custom field")).toHaveCount(0);
    await unlock(page);
    await expect(field(page, "Label")).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(dialog(page)).toHaveCount(0);
    await expect(button(page, "New field")).toBeFocused();

    await page.keyboard.press("Enter");
    await expect(field(page, "Label")).toBeFocused();
    await expect(options(page, WHO)).not.toHaveCount(1);
    await page.keyboard.type("Desk");
    await page.keyboard.press("Tab");
    await expect(field(page, "Name")).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(field(page, WHO)).toBeFocused();
    await page.keyboard.type("staff");
    await expect(selected(page, WHO)).toHaveText("staff");
    await page.keyboard.press("Tab");
    await expect(field(page, OWN)).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(button(page, "Cancel")).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(button(page, "Add field")).toBeFocused();
    expect(api.directory.changes).toEqual([]);
    await page.keyboard.press("Enter");
    await expect(heading(page)).toHaveText("Desk");
    await expect(heading(page)).toBeFocused();
    expect(api.directory.changes).toHaveLength(1);
  });
});

test.describe("field", () => {
  const NOTE = "This field can't be removed, and its name can't change.";
  const edit = async (page: Page, path = PATH) => {
    await page.goto(path);
    await button(page, "Edit").click();
    await expect(button(page, "Save")).toBeVisible();
  };
  const patch = (body: object) => ["PATCH", `${API}/${JOB_TITLE.name}`, body];

  test("details", async ({ page }) => {
    await page.goto(PATH);
    await expect(heading(page)).toHaveText("Job title");
    await expect(page).toHaveTitle("Job title – \u2068Example\u2069");
    await expect(main(page).getByText("Text field", { exact: true })).toBeVisible();
    await expect(main(page).getByText("ext_job_title", { exact: true })).toHaveCount(2);
    await expect(page.getByText(NOTE, { exact: true })).toBeVisible();
    await expect(terms(page)).toHaveText(["Label", "Name", WHO, OWN, "UUID"]);
    await expect(details(page)).toHaveText([
      "Job title",
      "ext_job_title",
      "staff",
      "Shown",
      JOB_TITLE.uuid,
    ]);
    await expect(button(page, "Copy UUID")).toBeVisible();
    await expect(page.getByRole("tab")).toHaveCount(0);
    await expect(button(page, "Delete")).toHaveCount(0);
    await main(page).getByRole("link", { name: "staff" }).click();
    await expect(page).toHaveURL(`/ui/groups/${STAFF.id}`);
    await expect(heading(page)).toHaveText("staff");

    await page.goto(`/ui/custom-fields/${DIET.name}`);
    await expect(details(page).nth(3)).toHaveText("Shown, and they can change it");
    await page.goto(`/ui/custom-fields/${BADGE.name}`);
    await expect(details(page).nth(3)).toHaveText("Hidden");
  });

  test("without a label, and with other access rules", async ({ page }) => {
    await page.goto(`/ui/custom-fields/${EYE_COLOUR.name}`);
    await expect(heading(page)).toHaveText("ext_eye_colour");
    await expect(main(page).getByText("ext_eye_colour", { exact: true })).toHaveCount(2);
    await expect(terms(page)).toHaveText(["Label", "Name", WHO, OWN, "Other access rules", "UUID"]);
    await expect(details(page)).toHaveText([
      "None",
      "ext_eye_colour",
      "Nobody",
      "Hidden",
      "example_person_eye_colour, example_optician. These can allow more people. Change them with the command line tool.",
      EYE_COLOUR.uuid,
    ]);
    await expect(main(page).getByRole("link")).toHaveCount(0);
  });

  test("access that the user can't see", async ({ page, api }) => {
    Object.assign(api.directory.customFields.fields.at(-1) ?? {}, { hasHiddenRule: true });
    await edit(page);
    await expect(field(page, "Label")).toBeVisible();
    await expect(page.getByRole("combobox")).toHaveCount(0);
    await button(page, "Cancel").click();
    await expect(terms(page)).toHaveText(["Label", "Name", "UUID"]);
  });

  test("change only the label", async ({ page, api }) => {
    await edit(page);
    await expect(field(page, "Label")).toBeFocused();
    await expect(field(page, "Label")).toHaveAccessibleDescription("");
    await expect(field(page, "Name")).toHaveCount(0);
    await expect(details(page)).toHaveText(["ext_job_title"]);
    for (const [label, problem] of [
      [" ", "Enter a label."],
      ["a".repeat(65), "Use at most 64 characters."],
    ] as const) {
      await field(page, "Label").fill(label);
      await button(page, "Save").click();
      await expect(alert(page)).toHaveText(problem);
      await expect(field(page, "Label")).toBeFocused();
    }
    expect(api.directory.changes).toEqual([]);

    await field(page, "Label").fill(" Role ");
    await page.keyboard.press("Enter");
    await expect(toast(page, "Saved")).toBeVisible();
    await expect(heading(page)).toHaveText("Role");
    await expect(details(page).first()).toHaveText("Role");
    await expect(button(page, "Edit")).toBeFocused();
    expect(api.directory.changes).toEqual([patch({ label: "Role" })]);
    await link(page, "Custom fields").first().click();
    await expect(rows(page)).toContainText(["Role"]);
    await expect(link(page, "Job title")).toHaveCount(0);
  });

  test("saved, but the new state can't be loaded", async ({ page, api }) => {
    await edit(page);
    await field(page, WHO).selectOption("Nobody");
    api.directory.customFields.list = json("databaseerror", 500);
    await button(page, "Save").click();
    await expect(toast(page, "Saved")).toBeVisible();
    // The page doesn't show who had access before.
    await expect(alert(page)).toBeVisible();
    await expect(details(page)).toHaveCount(0);
    api.directory.customFields.list = null;
    await button(page, "Try again").click();
    await expect(details(page).nth(2)).toHaveText("Nobody");
    expect(api.directory.changes).toHaveLength(1);
  });

  test("change only the access", async ({ page, api }) => {
    api.directory.entries.push(group(14, "board"));
    await edit(page);
    await expect(options(page, WHO)).toHaveText([
      "Nobody",
      "board",
      "staff",
      EVERYBODY.name,
      ADMINS.name,
    ]);
    await expect(selected(page, WHO)).toHaveText("staff");
    await expect(field(page, WHO)).toHaveAccessibleDescription(
      "The members of the group also need permission to see people.",
    );
    await expect(selected(page, OWN)).toHaveText("Shown");
    await field(page, WHO).selectOption("board");
    await button(page, "Save").click();
    await expect(details(page).nth(2)).toHaveText("board");

    await button(page, "Edit").click();
    await field(page, WHO).selectOption("Nobody");
    await field(page, OWN).selectOption("Hidden");
    await button(page, "Save").click();
    await expect(details(page)).toHaveText([
      "Job title",
      "ext_job_title",
      "Nobody",
      "Hidden",
      JOB_TITLE.uuid,
    ]);
    const board = group(14, "board").id;
    expect(api.directory.changes).toEqual([
      patch({ access: { group: board, own: "shown" } }),
      patch({ access: { group: null, own: "hidden" } }),
    ]);
  });

  test("the access of a field without a label", async ({ page, api }) => {
    await edit(page, `/ui/custom-fields/${EYE_COLOUR.name}`);
    await expect(field(page, "Label")).toHaveValue("");
    await field(page, WHO).selectOption("staff");
    await button(page, "Save").click();
    await expect(toast(page, "Saved")).toBeVisible();
    expect(api.directory.changes).toEqual([
      ["PATCH", `${API}/${EYE_COLOUR.name}`, { access: { group: STAFF.id, own: "hidden" } }],
    ]);
  });

  test("change nothing", async ({ page, api }) => {
    await edit(page);
    await button(page, "Save").click();
    await expect(button(page, "Edit")).toBeFocused();

    await button(page, "Edit").click();
    await field(page, "Label").fill("Role");
    await field(page, OWN).selectOption("Hidden");
    await button(page, "Cancel").click();
    await expect(button(page, "Edit")).toBeFocused();
    await expect(details(page).first()).toHaveText("Job title");
    await button(page, "Edit").click();
    await expect(field(page, "Label")).toHaveValue("Job title");
    await expect(selected(page, OWN)).toHaveText("Shown");
    // What the user undoes is not a change.
    await field(page, OWN).selectOption("Hidden");
    await field(page, OWN).selectOption("Shown");
    await button(page, "Save").click();
    await expect(button(page, "Edit")).toBeVisible();
    expect(api.directory.changes).toEqual([]);
  });

  test("the first label", async ({ page, api }) => {
    api.directory.customFields.firstLabel = true;
    await edit(page);
    await expect(field(page, "Label")).toHaveAccessibleDescription(UPGRADE);
  });

  test("failures keep the changes", async ({ page, api }) => {
    await edit(page);
    await field(page, "Label").fill("Role");
    await field(page, OWN).selectOption("Hidden");
    for (const [answer, text] of [
      [
        json("accessdenied", 403),
        "You don't have permission to change all of these details. Nothing was saved.",
      ],
      [json({ schemaviolation: "corrupted" }, 400), /The server doesn't accept/],
      [unreachable, /Can't reach the server/],
    ] as const) {
      api.directory.answers.push(answer);
      await button(page, "Save").click();
      await expect(alert(page)).toHaveText(text);
      await expect(field(page, "Label")).toHaveValue("Role");
      await expect(selected(page, OWN)).toHaveText("Hidden");
    }
    expect(api.directory.changes).toHaveLength(3);
    await button(page, "Save").click();
    await expect(heading(page)).toHaveText("Role");
    expect(api.directory.changes.at(-1)).toEqual(
      patch({ label: "Role", access: { group: STAFF.id, own: "hidden" } }),
    );
  });

  test("a group that was deleted", async ({ page, api }) => {
    const board = group(14, "board");
    api.directory.entries.push(board);
    await edit(page);
    await field(page, WHO).selectOption("board");
    api.directory.entries = api.directory.entries.filter(({ id }) => id !== board.id);
    await button(page, "Save").click();
    await expect(alert(page)).toHaveText("This group was deleted. Choose another one.");
    await expect(field(page, WHO)).toBeFocused();
    // The group that has access keeps it unless the user chooses another one.
    await expect(selected(page, WHO)).toHaveText("staff");
    await field(page, WHO).selectOption(ADMINS.name);
    await button(page, "Save").click();
    await expect(details(page).nth(2)).toHaveText(ADMINS.name);
  });

  test("too many groups to list", async ({ page, api }) => {
    api.directory.limit = 1;
    await edit(page);
    // The group that has access is always there.
    await expect(options(page, WHO)).toHaveText(["Nobody", "staff"]);
    await expect(selected(page, WHO)).toHaveText("staff");
    await field(page, "Search groups").fill(ADMINS.name);
    await field(page, WHO).selectOption(ADMINS.name);
    await expect(options(page, WHO)).toHaveText(["Nobody", "staff", ADMINS.name]);
    await button(page, "Save").click();
    await expect(details(page).nth(2)).toHaveText(ADMINS.name);
  });

  test("unlock, then edit", async ({ page, api }) => {
    api.lock();
    await page.goto(PATH);
    await button(page, "Edit").click();
    await unlock(page);
    await expect(field(page, "Label")).toBeFocused();
    expect(api.directory.changes).toEqual([]);
  });

  test("editing locks while the form is open", async ({ page, api }) => {
    await edit(page);
    await field(page, "Label").fill("Role");
    await field(page, OWN).selectOption("Hidden");
    api.lock();
    await page.evaluate(returnToPage);
    const lapsed = page.getByText("Editing has locked again. Your changes are still here.");
    await expect(lapsed).toBeVisible();
    await button(page, "Save").click();
    await unlock(page);
    await expect(lapsed).toHaveCount(0);
    await expect(field(page, "Label")).toHaveValue("Role");
    await expect(selected(page, OWN)).toHaveText("Hidden");
    // Only the user can send them again.
    expect(api.directory.changes).toEqual([]);

    // The client doesn't know this yet.
    api.lock();
    await button(page, "Save").click();
    await expect(lapsed).toBeVisible();
    await expect(alert(page)).toHaveCount(0);
    await button(page, "Save").click();
    await unlock(page);
    await button(page, "Save").click();
    await expect(heading(page)).toHaveText("Role");
    expect(api.directory.changes).toHaveLength(2);
  });

  for (const [state, text] of [
    ["elsewhere", "Its label can only be changed on idm-primary.example.com."],
    [
      "paused",
      "Its label can't change yet, because this server was restored from a backup. Whoever runs it first has to resume this with kanidmd resume-schema-publication.",
    ],
  ] as const) {
    test(`publication is ${state}`, async ({ page, api }) => {
      const { customFields } = api.directory;
      customFields.state = state;
      const more = "You can still change who sees it here.";
      await edit(page);
      await expect(page.getByRole("textbox")).toHaveCount(0);
      await expect(details(page)).toHaveText(["Job title", "ext_job_title"]);
      await expect(field(page, WHO)).toBeFocused();
      await field(page, OWN).selectOption("Hidden");
      await button(page, "Save").click();
      await expect(page.getByText(`${text} ${more}`, { exact: true })).toBeVisible();
      await expect(main(page)).not.toContainText(NOTE);
      expect(api.directory.changes).toEqual([
        patch({ access: { group: STAFF.id, own: "hidden" } }),
      ]);

      customFields.permissions.canGrant = false;
      await page.reload();
      await expect(page.getByText(text, { exact: true })).toBeVisible();
      await expect(main(page)).not.toContainText(more);
      await expect(button(page, "Edit")).toHaveCount(0);
    });
  }

  test("nobody has configured publication", async ({ page, api }) => {
    api.directory.customFields.state = "unset";
    await edit(page);
    await expect(page.getByRole("textbox")).toHaveCount(0);
    await expect(field(page, WHO)).toBeFocused();
  });

  test("permission for only a part", async ({ page, api }) => {
    const { customFields } = api.directory;
    customFields.permissions.canGrant = false;
    await edit(page);
    await expect(field(page, "Label")).toBeFocused();
    await expect(page.getByRole("combobox")).toHaveCount(0);
    await expect(details(page)).toHaveText(["ext_job_title"]);

    customFields.permissions = { canRead: true, canPublish: false, canGrant: true };
    await edit(page);
    await expect(page.getByRole("textbox")).toHaveCount(0);
    await expect(details(page)).toHaveText(["Job title", "ext_job_title"]);
    await expect(field(page, WHO)).toBeFocused();

    customFields.permissions.canGrant = false;
    api.lock();
    await page.goto(PATH);
    // Editing is locked, so the button is still here.
    await button(page, "Edit").click();
    await unlock(page);
    await expect(button(page, "Edit")).toHaveCount(0);
    await expect(button(page, "Save")).toHaveCount(0);
    await expect(details(page).first()).toHaveText("Job title");
  });

  test("whoever doesn't manage fields", async ({ page, api }) => {
    asPerson(api);
    api.lock();
    await page.goto(PATH);
    // They can see this field on their own profile.
    await expect(details(page)).toHaveText(["Job title", "ext_job_title", JOB_TITLE.uuid]);
    await expect(button(page, "Edit")).toHaveCount(0);
    await page.goto(`/ui/custom-fields/${BADGE.name}`);
    await expect(heading(page)).toHaveText("Custom field not found");
  });

  test("not a field", async ({ page, api }) => {
    for (const name of ["ext_nothing", JOB_TITLE.uuid, "x%2Fy"]) {
      await page.goto(`/ui/custom-fields/${name}`);
      await expect(heading(page)).toHaveText("Custom field not found");
    }
    await expect(main(page)).toContainText(
      "It may not have reached this server yet, or the address may be wrong.",
    );
    await link(page, "Go to custom fields").click();
    await expect(heading(page)).toHaveText("Custom fields");

    api.directory.customFields.list = json("databaseerror", 500);
    await page.goto(PATH);
    await expect(alert(page)).toBeVisible();
    api.directory.customFields.list = null;
    await button(page, "Try again").click();
    await expect(heading(page)).toHaveText("Job title");
  });
});

test.describe("labels", () => {
  const PERSON = `/ui/people/${CAROL.id}`;
  /** There is no field with the last name, for example because it is new. */
  const VALUES = {
    ext_badge: "A1",
    ext_diet: "None",
    ext_eye_colour: "Green",
    ext_job_title: "Engineer",
    ext_unknown: "?",
  };
  const NAMES = Object.keys(VALUES);
  const LABELS = ["Dietary needs", "ext_eye_colour", "ext_unknown", "Job title", "Work pass"];
  const ORDERED = ["None", "Green", "?", "Engineer", "A1"];

  test("of the details of a person", async ({ page, api }) => {
    // Whoever manages people can't always manage fields.
    asPerson(api);
    const { directory } = api;
    directory.readable = [...directory.readable, ...NAMES];
    directory.changeable = [...directory.changeable, "ext_badge", "ext_job_title"];
    Object.assign(directory.entries[0] ?? {}, VALUES);
    await page.goto(PERSON);
    await expect(terms(page)).toHaveText([
      /^Display/,
      "Username",
      /^Legal/,
      /^Email/,
      /^Valid/,
      /^Valid/,
      ...LABELS,
      "UUID",
    ]);
    expect((await details(page).allTextContents()).slice(-6, -1)).toEqual(ORDERED);

    await button(page, "Edit").click();
    await expect(field(page, "Job title")).toHaveValue("Engineer");
    const names = await page
      .getByRole("textbox")
      .evaluateAll((inputs) => inputs.map((input) => input.getAttribute("name")));
    expect(names.filter((name) => name?.startsWith("ext_"))).toEqual([
      "ext_job_title",
      "ext_badge",
    ]);
    await field(page, "Job title").fill("Manager");
    await field(page, "Work pass").fill("");
    await button(page, "Save").click();
    await expect(toast(page, "Saved")).toBeVisible();
    expect(directory.changes.at(-1)?.[2]).toEqual({
      id: CAROL.id,
      extAccessCheck: true,
      ext_job_title: "Manager",
      ext_badge: null,
    });
  });

  test("on the user's own profile", async ({ page, api }) => {
    asPerson(api);
    // The others are hidden from the user, so the server doesn't send their labels either.
    const { ext_diet, ext_job_title } = VALUES;
    api.profile.values = { ...api.profile.values, ext_diet, ext_job_title };
    api.profile.changeable.push("ext_diet");
    await page.goto("/ui/profile");
    await expect(main(page)).toContainText("Dietary needs");
    const shown = await terms(page).allTextContents();
    expect(shown.filter((name) => ["Dietary needs", "Job title"].includes(name))).toEqual([
      "Dietary needs",
      "Job title",
    ]);
    await expect(main(page)).not.toContainText("ext_");

    await button(page, "Edit").click();
    await expect(field(page, "Job title")).toHaveCount(0);
    await field(page, "Dietary needs").fill("Vegan");
    await button(page, "Save").click();
    await expect(main(page)).toContainText("Vegan");
    expect(api.profile.changes).toEqual([{ ext_diet: "Vegan" }]);
  });

  test("that don't load", async ({ page, api }) => {
    const { directory } = api;
    directory.readable = [...directory.readable, ...NAMES];
    directory.changeable = [...directory.changeable, "ext_job_title"];
    Object.assign(directory.entries[0] ?? {}, VALUES);
    api.profile.values = { ...api.profile.values, ext_job_title: "Engineer" };
    api.profile.changeable.push("ext_job_title");
    for (const answer of [json("databaseerror", 500), unreachable]) {
      directory.customFields.list = answer;
      await page.goto(PERSON);
      await expect(terms(page).filter({ hasText: "ext_" })).toHaveText(NAMES);
      await expect(alert(page)).toHaveCount(0);
      await button(page, "Edit").click();
      await field(page, "ext_job_title").fill("Manager");
      await button(page, "Cancel").click();

      await page.goto("/ui/profile");
      await expect(terms(page).filter({ hasText: "ext_" })).toHaveText(["ext_job_title"]);
      await expect(alert(page)).toHaveCount(0);
      await button(page, "Edit").click();
      await expect(field(page, "ext_job_title")).toHaveValue("Engineer");
    }
  });

  test("that change while the client is open", async ({ page, api }) => {
    api.directory.readable = [...api.directory.readable, "ext_job_title"];
    Object.assign(api.directory.entries[0] ?? {}, { ext_job_title: "Engineer" });
    await page.goto(PERSON);
    await expect(terms(page).filter({ hasText: "Job title" })).toBeVisible();
    await link(page, "Custom fields").click();
    await link(page, "Job title").click();
    await button(page, "Edit").click();
    await field(page, "Label").fill("Role");
    await button(page, "Save").click();
    await expect(heading(page)).toHaveText("Role");
    await link(page, "People").click();
    await link(page, "Carol Jones").click();
    await expect(terms(page).filter({ hasText: "Role" })).toBeVisible();
    await expect(main(page)).not.toContainText("Job title");
  });
});

for (const theme of ["light", "dark"] as const) {
  test.describe(`accessibility in the ${theme} theme`, () => {
    test.use({ colorScheme: theme });

    test("list", async ({ page, api }) => {
      const { customFields } = api.directory;
      customFields.fields.push(
        customField(56, `ext_${"a".repeat(60)}`, { label: "W".repeat(64), group: ADMINS.id }),
      );
      await page.goto("/ui/custom-fields");
      await expect(rows(page)).toHaveCount(5);
      await checkAccessibility(page);
      await search(page).fill("nothing");
      await expect(main(page)).toContainText("No matches");
      await checkAccessibility(page);
      customFields.state = "paused";
      await page.reload();
      await expect(main(page)).toContainText("Fields can't be added or relabelled yet");
      await checkAccessibility(page);
    });

    test("new field on a narrow screen", async ({ page, api }) => {
      api.directory.entries.push(group(14, `team_${"a".repeat(80)}`));
      api.directory.customFields.firstLabel = true;
      await page.setViewportSize(NARROW);
      await page.goto("/ui/custom-fields");
      await button(page, "New field").click();
      await expect(options(page, WHO)).not.toHaveCount(1);
      await checkAccessibility(page);
      await button(page, "Add field").click();
      await expect(alert(page)).toHaveCount(3);
      await checkAccessibility(page);
    });

    test("field", async ({ page, api }) => {
      await page.goto(PATH);
      await expect(main(page).getByRole("link", { name: "staff" })).toBeVisible();
      await checkAccessibility(page);
      await button(page, "Edit").click();
      await field(page, "Label").fill("");
      await button(page, "Save").click();
      await expect(alert(page)).toHaveCount(1);
      await checkAccessibility(page);

      const [first] = api.directory.customFields.fields;
      Object.assign(first ?? {}, { label: "W".repeat(64), others: ["a".repeat(80)] });
      await page.goto(`/ui/custom-fields/${BADGE.name}`);
      await expect(main(page)).toContainText("Other access rules");
      await checkAccessibility(page);
    });
  });
}
