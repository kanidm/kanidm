import { createHash } from "node:crypto";
import type { Locator, Page, Route } from "@playwright/test";
import * as v from "valibot";
import { checkAccessibility, NARROW } from "./accessibility.ts";
import {
  BOB,
  type MockApi,
  OPERATION_ID,
  PASSWORD,
  expect,
  json,
  returnToPage,
  test,
  unlockedSession,
  unreachable,
} from "./api.ts";
import { CAROL, DAVE, EVERYBODY, ROBOT, STAFF, WIKI } from "./directory.ts";

const PATH = `/ui/oauth2-clients/${WIKI.id}`;
const API = `/v1/oauth2/${WIKI.id}/_registration`;
const TAB = "Connected apps";
const SCOPE_MAP = "oauth2_rs_scope_map";
const id = (number: number) => `44444444-0000-4000-8000-${String(number).padStart(12, "0")}`;
const REGISTRATION = id(1);
const OTHER_REGISTRATION = id(2);
const GENERATION = id(3);
const REPLICA = id(4);
const OTHER_REPLICA = id(5);
const OTHER_GENERATION = id(6);
const OBSERVED_AT = 1_800_000_000;

const Cursor = v.strictObject({
  registration: v.string(),
  person: v.string(),
  grant: v.string(),
});
const Query = v.strictObject({
  grants: v.strictObject({
    registration: v.nullable(v.string()),
    person: v.nullable(v.string()),
    include_inactive: v.boolean(),
    after: v.nullable(Cursor),
    limit: v.literal(100),
  }),
});
type Query = v.InferOutput<typeof Query>["grants"];
type Cursor = v.InferOutput<typeof Cursor>;

const cursor = ({ registration, person, grant }: Cursor): Cursor => ({
  registration,
  person,
  grant,
});
const cursorKey = (row: Cursor) => `${row.registration}${row.person}${row.grant}`;
type GrantState = "active" | "pending" | "blocked" | "expired" | "revoked";
const makeGrant = (
  number: number,
  state: GrantState = "active",
  holder = CAROL,
  registration = REGISTRATION,
) => ({
  grant: id(number),
  registration,
  person: holder.id,
  person_name: `${holder.name}@example.com`,
  // A label is unverified text, including when it resembles a link or markup.
  unverified_label: "<Example client>",
  scopes: ["openid"],
  resources: [] as string[],
  state,
  authorised_at: OBSERVED_AT - 30,
  issued_at: OBSERVED_AT - 20,
  ...(state === "revoked" ? { revoked_at: OBSERVED_AT - 10 } : {}),
  ...(state === "expired" ? { expires_at: OBSERVED_AT - 10 } : {}),
});
type Grant = ReturnType<typeof makeGrant>;
type Policy = {
  allowed_profiles: ("interactive" | "background_dpop")[] | null;
  generation: string;
  scopes: string[];
  eligible: string[];
  eligible_hidden: boolean;
  keys: unknown[];
};

function makePolicy(more: Partial<Policy> = {}): Policy {
  return {
    generation: GENERATION,
    scopes: ["openid"],
    allowed_profiles: ["interactive"],
    eligible: [],
    eligible_hidden: false,
    keys: [],
    ...more,
  };
}

/** Differs with everything that the server says about a policy, apart from the keys. */
function revisionOf({ keys: _keys, ...content }: Policy): string {
  const hash = createHash("sha256").update(JSON.stringify(content)).digest("hex");
  return [hash.slice(0, 8), hash.slice(8, 12), `8${hash.slice(13, 16)}`, `8${hash.slice(17, 20)}`]
    .concat(hash.slice(20, 32))
    .join("-");
}

/** What a change names of the settings that the user saw. */
const seen = (policy = makePolicy()) => ({
  generation: policy.generation,
  revision: revisionOf(policy),
});

const Change = v.object({ generation: v.string(), revision: v.string() });
const PolicyChange = v.union([
  v.pipe(
    v.object({ set_scopes: Change }),
    v.transform((change) => change.set_scopes),
  ),
  v.pipe(
    v.object({ update_eligible: Change }),
    v.transform((change) => change.update_eligible),
  ),
]);

/** Whether the server refuses this, because it has other settings than the user saw. */
function isStale(body: unknown, policy: Policy | null): boolean {
  const { output, success } = v.safeParse(PolicyChange, body);
  return (
    success && (output.generation !== policy?.generation || output.revision !== revisionOf(policy))
  );
}

function grantPage(rows: Grant[], query: Query, canRevoke: boolean | undefined) {
  const matching = rows
    .filter((row) => !query.registration || row.registration === query.registration)
    .filter((row) => !query.person || row.person === query.person)
    .filter((row) => query.include_inactive || row.state === "active" || row.state === "pending")
    .toSorted((a, b) => cursorKey(a).localeCompare(cursorKey(b)));
  const registrations = [...Map.groupBy(matching, (row) => row.registration)].map(
    ([registration, grants]) => ({
      registration,
      grants: grants.length,
      people: new Set(grants.map(({ person }) => person)).size,
      ...(canRevoke === undefined ? {} : { can_revoke: canRevoke }),
    }),
  );
  const remaining = matching.filter(
    (row) => !query.after || cursorKey(row) > cursorKey(query.after),
  );
  const grants = remaining.slice(0, query.limit);
  const last = grants.at(-1);
  return {
    replica: REPLICA,
    observed_at: OBSERVED_AT,
    partial: false,
    registrations,
    grants,
    next: last && remaining.length > grants.length ? cursor(last) : null,
  };
}

type Handler = (route: Route) => Promise<void>;
type GrantPage = ReturnType<typeof grantPage>;

/** Independent fixtures for the public Rust wire. State changes only on the scripted response. */
async function mockRegistration(
  page: Page,
  directory: MockApi["directory"],
  available: unknown = true,
) {
  const mock = {
    policy: makePolicy() as Policy | null,
    conflicts: [] as string[],
    grants: [] as Grant[],
    canRevoke: true as boolean | undefined,
    queries: [] as ("status" | Query)[],
    commands: [] as unknown[],
    answerStatus: undefined as Handler | undefined,
    answerGrants: undefined as ((query: Query, result: GrantPage) => Handler) | undefined,
    answerCommand: undefined as ((body: unknown) => Handler) | undefined,
  };
  await page.route("**/v1/self/_administration", (route) =>
    json({
      ...directory.administration,
      custom_field: directory.customFields.administration,
      // Null here means the response omits the additive field (an older daemon).
      ...(available === null ? {} : { dynamic_registration_available: available }),
    })(route),
  );
  await page.route(`**${API}/_query`, async (route) => {
    const request = route.request();
    expect(request.method()).toBe("POST");
    const body: unknown = request.postDataJSON();
    if (body === "status") {
      mock.queries.push(body);
      return (
        mock.answerStatus ??
        json({
          status: {
            policy: mock.policy && { ...mock.policy, revision: revisionOf(mock.policy) },
            conflicting_generations: mock.conflicts,
            introspection_requires_authentication: false,
            introspection_credential_configured: false,
          },
        })
      )(route);
    }
    const { grants: query } = v.parse(Query, body);
    mock.queries.push(query);
    const grants = grantPage(mock.grants, query, mock.canRevoke);
    return (mock.answerGrants?.(query, grants) ?? json({ grants }))(route);
  });
  await page.route(`**${API}`, (route) => {
    const request = route.request();
    expect(request.method()).toBe("POST");
    const body: unknown = request.postDataJSON();
    mock.commands.push(body);
    if (isStale(body, mock.policy)) {
      return json("invalidstate", 409)(route);
    }
    return (mock.answerCommand?.(body) ?? json("accessdenied", 403))(route);
  });
  return mock;
}

const button = (within: Page | Locator, name: string | RegExp) =>
  within.getByRole("button", { name, exact: typeof name === "string" });
const alert = (within: Page | Locator) => within.getByRole("alert");
const dialog = (page: Page, name: string) => page.getByRole("dialog", { name, exact: true });
const appLink = (within: Page | Locator, name = "<Example client>") =>
  within.getByRole("link", { name, exact: true });

/** The row of an app in the list. */
const appRow = (page: Page, panel: Locator, name?: string) =>
  panel.getByRole("listitem").filter({ has: appLink(page, name) });

const UNCONFIRMED = "The server didn't confirm whether";
const LOOK_AGAIN = "Close this and look at it again.";
const NO_APPS = "No connected apps.";

async function visit(page: Page) {
  await page.goto(PATH);
  await page.getByRole("tab", { name: TAB }).click();
  return page.getByRole("tabpanel", { name: TAB });
}

async function visitApp(page: Page, app = REGISTRATION) {
  await page.goto(`${PATH}/apps/${app}`);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  return page.getByRole("main");
}

async function unlockEditing(page: Page) {
  const unlock = dialog(page, "Unlock editing");
  await unlock.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await button(unlock, "Unlock").click();
  await expect(unlock).toHaveCount(0);
}

/** After such a failure, the user has to look at the page again before another attempt. */
async function expectOver(within: Locator) {
  await expect(button(within, "Close")).toBeVisible();
  await expect(within.getByRole("button")).toHaveCount(1);
}

test.beforeEach(({ api }) => {
  api.directory.administer();
  api.unlock();
});

for (const available of [false, null] as const) {
  test(`has no tab for connected apps when availability is ${available === null ? "omitted" : "false"}`, async ({
    page,
    api,
  }) => {
    const mock = await mockRegistration(page, api.directory, available);
    await page.goto(PATH);
    await expect(page.getByRole("heading", { name: "Team Wiki" })).toBeVisible();
    await expect(page.getByRole("tab", { name: "Access" })).toBeVisible();
    await expect(page.getByRole("tab", { name: TAB })).toHaveCount(0);
    expect(mock.queries).toEqual([]);
    expect(mock.commands).toEqual([]);
  });
}

test("turns this on with explicit scopes and profiles, and nobody allowed yet", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  mock.policy = null;
  mock.answerCommand = () => {
    mock.policy = makePolicy({ allowed_profiles: ["interactive", "background_dpop"] });
    return json({ applied: { generation: GENERATION } });
  };
  const panel = await visit(page);
  await expect(panel).toContainText("Off. Nobody can connect an app this way.");
  // There are no apps to show either.
  await expect(panel.getByRole("heading", { name: TAB })).toHaveCount(0);
  await button(panel, "Turn on").click();
  const form = dialog(page, "Let apps connect themselves?");
  await expect(form).toContainText("Until then nobody can connect an app");
  await form.getByRole("checkbox", { name: "Name and username" }).uncheck();
  await form.getByRole("checkbox", { name: "email" }).uncheck();
  await form.getByLabel("Other scopes", { exact: true }).fill("wiki:read");

  const short = form.getByRole("checkbox", { name: "For a short time" });
  await short.uncheck();
  await button(form, "Turn on").click();
  await expect(form).toContainText("Choose at least one.");
  await expect(short).toBeFocused();
  expect(mock.commands).toEqual([]);

  await short.check();
  await form.getByRole("checkbox", { name: "For longer" }).check();
  await checkAccessibility(page);
  await button(form, "Turn on").click();
  await expect(form).toHaveCount(0);
  await expect(panel).toContainText("Nobody can connect apps yet.");
  expect(mock.commands).toEqual([
    {
      enable: {
        allowed_profiles: ["interactive", "background_dpop"],
        scopes: ["openid", "wiki:read"],
        eligible: [],
      },
    },
  ]);
});

for (const answer of ["network loss", "malformed success", "server error"] as const) {
  test(`does not repeat a change to the settings after ${answer}`, async ({ page, api }) => {
    const mock = await mockRegistration(page, api.directory);
    mock.policy = null;
    const answers = {
      "network loss": unreachable,
      "malformed success": json({ applied: {} }),
      "server error": json("backend", 500),
    };
    mock.answerCommand = () => {
      mock.policy = makePolicy();
      return answers[answer];
    };
    const panel = await visit(page);
    await button(panel, "Turn on").click();
    const form = dialog(page, "Let apps connect themselves?");
    await button(form, "Turn on").click();
    await expect(form).toContainText(`${UNCONFIRMED} this was turned on.`);
    if (answer === "server error") {
      await expect(form.getByText(OPERATION_ID, { exact: true })).toBeVisible();
    }
    await expectOver(form);
    // The page behind shows what the server says now.
    await button(form, "Close").click();
    await expect(button(panel, "Turn off")).toBeVisible();
    expect(mock.commands).toHaveLength(1);
  });
}

test("offers no other attempt until the settings are loaded after a lost answer", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  mock.policy = null;
  const pending = Promise.withResolvers<void>();
  mock.answerCommand = () => {
    mock.answerStatus = async (route) => {
      await pending.promise;
      return json("backend", 500)(route);
    };
    return unreachable;
  };
  const panel = await visit(page);
  await button(panel, "Turn on").click();
  const form = dialog(page, "Let apps connect themselves?");
  await button(form, "Turn on").click();
  await expect(form).toContainText(`${UNCONFIRMED} this was turned on.`);
  await expectOver(form);
  await button(form, "Close").click();
  // The earlier settings would look as if the change was not made.
  await expect(panel).not.toContainText("Off. Nobody can connect an app this way.");
  await expect(button(panel, "Turn on")).toHaveCount(0);
  pending.resolve();
  await expect(alert(panel)).toContainText(OPERATION_ID);
  await expect(button(panel, "Turn on")).toHaveCount(0);
  await expect(panel).not.toContainText("Off. Nobody can connect an app this way.");
  mock.answerStatus = undefined;
  await button(panel, "Try again").click();
  await expect(button(panel, "Turn on")).toBeVisible();
  expect(mock.commands).toHaveLength(1);
});

for (const [what, answer] of [
  ["is refused", json("accessdenied", 403)],
  ["has nobody", json({ schemas: [], totalResults: 0, resources: [] })],
] as const) {
  test(`a removal keeps who it is about if looking them up ${what}`, async ({ page, api }) => {
    const mock = await mockRegistration(page, api.directory);
    const policy = makePolicy({ eligible: [STAFF.id] });
    mock.policy = policy;
    mock.answerCommand = () => json({ applied: { generation: GENERATION } });
    const panel = await visit(page);
    await button(panel, `Remove ${STAFF.name}`).click();
    const form = dialog(page, `Remove ${STAFF.name}?`);
    await expect(form).toContainText("Its members can't connect apps");
    api.directory.list = answer;
    const lookup = page.waitForResponse((response) => response.url().includes("filter="));
    await page.evaluate(returnToPage);
    await lookup;
    await expect(page.getByText(STAFF.id)).toBeAttached();
    await expect(form).toContainText("Its members can't connect apps");
    await button(form, "Remove").click();
    await expect(form).toHaveCount(0);
    expect(mock.commands).toEqual([
      { update_eligible: { ...seen(policy), add: [], remove: [STAFF.id] } },
    ]);
  });
}

test("removes nobody if others are allowed by then", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  const before = makePolicy({ eligible: [CAROL.id] });
  mock.policy = before;
  const panel = await visit(page);
  await button(panel, `Remove ${CAROL.displayname}`).click();
  const form = dialog(page, `Remove ${CAROL.displayname}?`);
  await expect(form).toBeVisible();
  const after = makePolicy({ eligible: [], eligible_hidden: true });
  mock.policy = after;
  await page.evaluate(returnToPage);
  await expect(page.getByText("People or groups that you can't see")).toBeAttached();
  await button(form, "Remove").click();
  await expect(form).toContainText(LOOK_AGAIN);
  await expectOver(form);
  expect(mock.commands).toEqual([
    { update_eligible: { ...seen(before), add: [], remove: [CAROL.id] } },
  ]);
  expect(mock.policy).toEqual(after);
});

test("sends no change if another account signed in meanwhile", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  const panel = await visit(page);
  await button(panel, "Turn off").click();
  // Another tab has done this.
  api.session = json({ ...BOB, privilege: unlockedSession().privilege });
  await button(dialog(page, "Turn this off?"), "Turn off").click();
  await expect(page.getByText(BOB.spn, { exact: true })).toBeAttached();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(mock.commands).toEqual([]);
});

test("unlocking editing opens the form and sends nothing", async ({ page, api }) => {
  api.lock();
  api.login.unlockMethod = "password";
  const mock = await mockRegistration(page, api.directory);
  mock.policy = null;
  const panel = await visit(page);
  await button(panel, "Turn on").click();
  await unlockEditing(page);
  await expect(dialog(page, "Let apps connect themselves?")).toBeVisible();
  expect(mock.commands).toEqual([]);
});

test("a form that is open when editing locks sends nothing until the user confirms again", async ({
  page,
  api,
}) => {
  api.login.unlockMethod = "password";
  const mock = await mockRegistration(page, api.directory);
  mock.answerCommand = () => json({ applied: { generation: GENERATION } });
  const panel = await visit(page);
  await button(panel, "Change what apps can ask for").click();
  const form = dialog(page, "What apps can ask for");
  await form.getByLabel("Other scopes", { exact: true }).fill("wiki:read");
  api.lock();
  await page.evaluate(returnToPage);
  await expect(form).toContainText("Editing has locked");
  await button(form, "Save").click();
  await unlockEditing(page);
  await expect(form.getByLabel("Other scopes", { exact: true })).toHaveValue("wiki:read");
  expect(mock.commands).toEqual([]);
  await button(form, "Save").click();
  await expect(form).toHaveCount(0);
  expect(mock.commands).toEqual([{ set_scopes: { ...seen(), scopes: ["openid", "wiki:read"] } }]);
});

test("hides the settings when access to them is lost", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  const panel = await visit(page);
  await expect(appLink(panel)).toBeVisible();
  await expect(button(panel, "Turn off")).toBeVisible();
  // An open form stays as it is, and the server refuses it.
  await button(panel, "Change what apps can ask for").click();
  const form = dialog(page, "What apps can ask for");
  await form.getByLabel("Other scopes", { exact: true }).fill("wiki:read");
  mock.answerStatus = json("accessdenied", 403);
  await page.evaluate(returnToPage);
  await expect(page.getByText("You don't have permission to see how apps")).toBeAttached();
  await button(form, "Save").click();
  await expect(alert(form)).toContainText("You don't have permission");
  expect(mock.commands).toHaveLength(1);
  await button(form, "Cancel").click();
  await expect(panel).toContainText("You don't have permission to see how apps connect");
  await expect(panel.getByRole("button")).toHaveCount(0);
  await expect(panel.getByRole("link")).toHaveCount(0);
});

test("says when this is not available for the client", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.answerStatus = json("nomatchingentries", 404);
  const panel = await visit(page);
  await expect(panel).toContainText("Apps can't connect themselves to Team Wiki on this server.");
  await expect(panel.getByRole("button")).toHaveCount(0);
  expect(mock.commands).toEqual([]);
});

test("shows the settings again after they could not be loaded", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.answerStatus = json("backend", 500);
  const panel = await visit(page);
  await expect(alert(panel)).toContainText(OPERATION_ID);
  await expect(button(panel, "Turn on")).toHaveCount(0);
  mock.answerStatus = undefined;
  await button(panel, "Try again").click();
  await expect(button(panel, "Turn off")).toBeVisible();
  await expect(alert(panel)).toHaveCount(0);
});

test("allows a group and removes a person without replacing those that are hidden", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  const withEligible = (...eligible: string[]) =>
    makePolicy({ allowed_profiles: null, eligible, eligible_hidden: true });
  mock.policy = withEligible(CAROL.id);
  mock.answerCommand = () => {
    mock.policy =
      mock.commands.length === 1
        ? withEligible(CAROL.id, EVERYBODY.id)
        : withEligible(EVERYBODY.id);
    return json({ applied: { generation: GENERATION } });
  };
  const panel = await visit(page);
  await expect(panel).toContainText("Unknown, because an older version");
  await expect(panel).toContainText("People or groups that you can't see");
  await button(panel, "Allow").click();
  const form = dialog(page, "Allow a person or group");
  const name = form.getByRole("combobox", { name: "Name" });
  await name.fill(ROBOT.name);
  await button(form, "Allow").click();
  await expect(form).toContainText("No person or group that you can see has this name.");
  // The server would take this for the first name.
  await name.fill(`${STAFF.name}, ${EVERYBODY.name}`);
  await button(form, "Allow").click();
  await expect(form).toContainText("No person or group that you can see has this name.");
  await name.fill(CAROL.name);
  await button(form, "Allow").click();
  await expect(form).toContainText("This is already in the list.");
  expect(mock.commands).toEqual([]);

  await name.fill(`${EVERYBODY.name}@example.com`);
  await button(form, "Allow").click();
  await expect(form).toHaveCount(0);
  await expect(button(panel, `Remove ${EVERYBODY.name}`)).toBeVisible();
  await button(panel, `Remove ${CAROL.displayname}`).click();
  await button(dialog(page, `Remove ${CAROL.displayname}?`), "Remove").click();
  await expect(button(panel, `Remove ${CAROL.displayname}`)).toHaveCount(0);
  await expect(panel).toContainText("People or groups that you can't see");
  expect(mock.commands).toEqual([
    { update_eligible: { ...seen(withEligible(CAROL.id)), add: [EVERYBODY.id], remove: [] } },
    {
      update_eligible: {
        ...seen(withEligible(CAROL.id, EVERYBODY.id)),
        add: [],
        remove: [CAROL.id],
      },
    },
  ]);
});

test("shows the settings without controls to someone who can only see them", async ({
  page,
  api,
}) => {
  api.directory.changeable = api.directory.changeable.filter(
    (attribute) => attribute !== SCOPE_MAP,
  );
  api.directory.removable = [SCOPE_MAP];
  const mock = await mockRegistration(page, api.directory);
  mock.policy = makePolicy({ eligible: [STAFF.id] });
  const panel = await visit(page);
  await expect(panel).toContainText("You don't have permission to change these settings.");
  await expect(panel.getByRole("link", { name: STAFF.name })).toBeVisible();
  // The other one is for the search.
  await expect(button(panel, "Technical details")).toBeVisible();
  await expect(button(panel, "Show the choices")).toBeVisible();
  await expect(panel.getByRole("button")).toHaveCount(2);
  expect(mock.commands).toEqual([]);
});

test("the ID of the settings is in the technical details", async ({ page, api }) => {
  await mockRegistration(page, api.directory);
  const panel = await visit(page);
  const details = button(panel, "Technical details");
  await expect(details).toHaveAttribute("aria-expanded", "false");
  await expect(panel.getByText(GENERATION, { exact: true })).toBeHidden();
  await details.click();
  await expect(details).toHaveAttribute("aria-expanded", "true");
  await expect(panel.getByText(GENERATION, { exact: true })).toBeVisible();
  await checkAccessibility(page);
});

for (const status of [400, 403] as const) {
  test(`keeps the settings after a rejected change (${status})`, async ({ page, api }) => {
    const mock = await mockRegistration(page, api.directory);
    mock.answerCommand = () => json(status === 400 ? "invalidvaluestate" : "accessdenied", status);
    const panel = await visit(page);
    await button(panel, "Change what apps can ask for").click();
    const form = dialog(page, "What apps can ask for");
    await form.getByRole("checkbox", { name: "openid" }).uncheck();
    const others = form.getByLabel("Other scopes", { exact: true });
    // A scope that has a checkbox is not enabled by both.
    const email = form.getByRole("checkbox", { name: "Email address" });
    await expect(email).not.toBeChecked();
    await others.fill("email, wiki:read");
    await expect(email).toBeChecked();
    await email.uncheck();
    await expect(others).toHaveValue("wiki:read");
    await button(form, "Save").click();
    await expect(alert(form)).toBeVisible();
    // The user can correct it.
    await expect(others).toHaveValue("wiki:read");
    await expect(button(form, "Save")).toBeEnabled();
    expect(mock.commands).toEqual([{ set_scopes: { ...seen(), scopes: ["wiki:read"] } }]);
    expect(mock.policy?.scopes).toEqual(["openid"]);
  });
}

for (const [what, replacement] of [
  ["were turned on again", makePolicy({ generation: OTHER_GENERATION })],
  ["have other scopes", makePolicy({ scopes: ["profile"] })],
] as const) {
  test(`changes no scopes if the settings ${what}`, async ({ page, api }) => {
    const mock = await mockRegistration(page, api.directory);
    const panel = await visit(page);
    await button(panel, "Change what apps can ask for").click();
    const form = dialog(page, "What apps can ask for");
    await form.getByLabel("Other scopes", { exact: true }).fill("wiki:read");
    mock.policy = replacement;
    await button(form, "Save").click();
    await expect(form).toContainText(LOOK_AGAIN);
    await expectOver(form);
    await button(form, "Close").click();
    await expect(panel.getByText(replacement.scopes.join(", "), { exact: true })).toBeVisible();
    expect(mock.commands).toEqual([{ set_scopes: { ...seen(), scopes: ["openid", "wiki:read"] } }]);
    expect(mock.policy).toEqual(replacement);
  });
}

test("allows nobody if the apps can ask for more by then", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  const panel = await visit(page);
  await button(panel, "Allow").first().click();
  const form = dialog(page, "Allow a person or group");
  await form.getByRole("combobox", { name: "Name" }).fill(CAROL.name);
  mock.policy = makePolicy({ scopes: ["openid", "email"] });
  await button(form, "Allow").click();
  await expect(form).toContainText(LOOK_AGAIN);
  await expect(button(form, "Allow")).toHaveCount(0);
  await button(form, "Close").click();
  await expect(panel.getByText("openid, email", { exact: true })).toBeVisible();
  expect(mock.commands).toEqual([{ update_eligible: { ...seen(), add: [CAROL.id], remove: [] } }]);
  expect(mock.policy.eligible).toEqual([]);
});

test("says so if the right to a change was lost after the form opened", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  const panel = await visit(page);
  await button(panel, "Turn off").click();
  const form = dialog(page, "Turn this off?");
  api.directory.changeable = api.directory.changeable.filter(
    (attribute) => attribute !== SCOPE_MAP,
  );
  await button(form, "Turn off").click();
  await expect(alert(form)).toContainText("You don't have permission");
  expect(mock.commands).toEqual([{ disable: { generation: GENERATION } }]);
  await button(form, "Cancel").click();
  await expect(button(panel, "Turn off")).toHaveCount(0);
});

test("sends no change if the session could not be confirmed", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.answerCommand = () => {
    mock.policy = null;
    return json({ revoked: { grants: 0, observed_at: OBSERVED_AT } });
  };
  const panel = await visit(page);
  await button(panel, "Turn off").click();
  const form = dialog(page, "Turn this off?");
  const { session } = api;
  api.session = json("backend", 500);
  await button(form, "Turn off").click();
  await expect(form).toContainText("Your access couldn't be confirmed, so nothing was changed.");
  await expect(form).not.toContainText(UNCONFIRMED);
  expect(mock.commands).toEqual([]);
  api.session = session;
  await button(form, "Turn off").click();
  await expect(form).toHaveCount(0);
  await expect(panel).toContainText("Off. Nobody can connect an app this way.");
  expect(mock.commands).toEqual([{ disable: { generation: GENERATION } }]);
});

for (const result of ["both", "only one"] as const) {
  test(`turns off ${result} of two conflicting settings`, async ({ page, api }) => {
    const mock = await mockRegistration(page, api.directory);
    mock.policy = null;
    mock.conflicts = [GENERATION, OTHER_GENERATION];
    mock.answerCommand = () => {
      if (mock.commands.length === 1) {
        mock.conflicts = [];
        mock.policy = makePolicy({ generation: OTHER_GENERATION });
      } else if (result === "only one") {
        return json("backend", 500);
      } else {
        mock.policy = null;
      }
      return json({ revoked: { grants: 0, observed_at: OBSERVED_AT } });
    };
    const panel = await visit(page);
    await expect(alert(panel)).toContainText("This was turned on more than once");
    await checkAccessibility(page);
    await button(panel, "Turn off").click();
    const form = dialog(page, "Turn this off completely?");
    await button(form, "Turn off").click();
    if (result === "both") {
      await expect(form).toHaveCount(0);
      await expect(panel).toContainText("Off. Nobody can connect an app this way.");
    } else {
      await expect(form).toContainText("Only some of this was confirmed.");
      await expectOver(form);
    }
    expect(mock.commands).toEqual([
      { disable: { generation: GENERATION } },
      { disable: { generation: OTHER_GENERATION } },
    ]);
  });
}

test("lists apps with the people who approved them, and finds those of one person", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [
    makeGrant(100),
    makeGrant(101, "active", DAVE),
    { ...makeGrant(102, "pending", DAVE, OTHER_REGISTRATION), unverified_label: "Second app" },
  ];
  const panel = await visit(page);
  await expect(appRow(page, panel)).toContainText("carol and dave");
  await expect(appRow(page, panel, "Second app")).toContainText("Waiting for the app");

  const search = panel.getByRole("combobox", { name: "Person or app ID" });
  await search.fill("nobody-has-this-name");
  await expect(panel).toContainText("Choose a person, or enter a full app ID.");
  await expect(appLink(panel)).toHaveCount(0);
  await search.fill(`${CAROL.name}@example.com`);
  await expect(appLink(panel)).toBeVisible();
  await search.fill(CAROL.name);
  await expect(appLink(panel)).toBeVisible();
  await expect(appLink(panel, "Second app")).toHaveCount(0);
  const query = { registration: null, include_inactive: false, after: null, limit: 100 } as const;
  expect(mock.queries).toContainEqual({ ...query, person: CAROL.id });
  await search.fill(OTHER_REGISTRATION);
  await expect(appLink(panel, "Second app")).toBeVisible();
  await expect(appLink(panel)).toHaveCount(0);
  expect(mock.queries).toContainEqual({
    ...query,
    registration: OTHER_REGISTRATION,
    person: null,
  });

  // Some people are only known by their ID.
  await search.fill(CAROL.id);
  await expect(appLink(panel)).toBeVisible();
  await expect(appLink(panel, "Second app")).toHaveCount(0);
  await search.fill(OTHER_REGISTRATION);

  // Somebody who can't see the list hears what it has.
  const announced = panel.getByRole("status").filter({ hasText: /./ });
  await expect(announced).toHaveText("1 of 1");
  await search.fill(id(999));
  await expect(announced).toHaveText("No connected app or approval matches this ID.");
  await search.fill(OTHER_REGISTRATION);

  // What the user chose returns with the page.
  await appLink(panel, "Second app").click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Second app");
  await page.goBack();
  await expect(search).toHaveValue(OTHER_REGISTRATION);
  await expect(appLink(panel, "Second app")).toBeVisible();
});

test("loads more apps when the user asks for them", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = Array.from({ length: 130 }, (_, index) => ({
    ...makeGrant(1000 + index, "active", CAROL, id(2000 + index)),
    unverified_label: `App ${index + 1}`,
  }));
  const panel = await visit(page);
  const more = button(panel, "Show more");
  await expect(panel).toContainText("20 of 130");
  for (const shown of [40, 60, 80, 100, 120]) {
    await more.click();
    await expect(panel).toContainText(`${shown} of 130`);
  }
  await expect(appRow(page, panel, "App 101")).toBeFocused();
  await more.click();
  await expect(appLink(panel, "App 130")).toBeVisible();
  await expect(more).toHaveCount(0);
  const last = mock.grants.toSorted((a, b) => cursorKey(a).localeCompare(cursorKey(b)))[99];
  if (!last) {
    throw new Error("Missing cursor grant");
  }
  expect(mock.queries.filter((query) => query !== "status" && query.after)).toEqual([
    {
      registration: null,
      person: null,
      include_inactive: false,
      after: cursor(last),
      limit: 100,
    },
  ]);
});

test("does not mix what the server says at different times, and hides it if access is lost", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  const all = Array.from({ length: 101 }, (_, index) => ({
    ...makeGrant(1000 + index, "active", index === 0 ? DAVE : CAROL, id(2000 + index)),
    unverified_label: `App ${index + 1}`,
  }));
  mock.grants = all;
  const panel = await visit(page);
  await expect(panel).toContainText(DAVE.name);
  for (const shown of [40, 60, 80, 100]) {
    await button(panel, "Show more").click();
    await expect(panel).toContainText(`${shown} of 101`);
  }
  // By now the user can't see what one of the people approved.
  mock.grants = all.slice(1);
  await button(panel, "Show more").click();
  await expect(panel).toContainText("Something changed while this page was loading.");
  await expect(panel.getByRole("link")).toHaveCount(0);
  await expect(panel).not.toContainText(DAVE.name);
  await button(panel, "Try again").click();
  await expect(appLink(panel, "App 2")).toBeVisible();
  await expect(appLink(panel, "App 1")).toHaveCount(0);

  // A refused search hides the whole list too.
  mock.answerGrants = () => json("accessdenied", 403);
  const search = panel.getByRole("combobox", { name: "Person or app ID" });
  await search.fill(REGISTRATION);
  await expect(alert(panel)).toBeVisible();
  await search.fill("");
  // Close the suggestions, which are over the list.
  await search.press("Escape");
  await expect(alert(panel)).toBeVisible();
  await expect(panel.getByRole("link")).toHaveCount(0);
  // Nor do they return while the page loads for a session that is locked.
  const pending = Promise.withResolvers<void>();
  mock.answerGrants = () => async (route) => {
    await pending.promise;
    return json("accessdenied", 403)(route);
  };
  api.lock();
  await page.evaluate(returnToPage);
  try {
    await expect(panel.getByText("Loading…")).toBeVisible();
    await expect(panel.getByRole("link")).toHaveCount(0);
  } finally {
    pending.resolve();
  }
});

test("shows the state of an app with more approvals than fit on a page", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = Array.from({ length: 101 }, (_, index) => makeGrant(1000 + index, "blocked"));
  const panel = await visit(page);
  await panel.getByRole("checkbox", { name: "Show blocked and ended" }).check();
  await expect(appRow(page, panel)).toContainText("Blocked");

  mock.answerGrants = (query, grants) => (query.after ? json("backend", 500) : json({ grants }));
  await page.reload();
  await panel.getByRole("checkbox", { name: "Show blocked and ended" }).check();
  await expect(alert(panel)).toBeVisible();
  mock.answerGrants = undefined;
  await button(panel, "Try again").click();
  await expect(appRow(page, panel)).toContainText("Blocked");
  await expect(alert(panel)).toHaveCount(0);
});

test("shows the resource of an approval, and says so if it was removed", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  const resource = "https://api.example.test/teams/Engineering%2FRead?version=1";
  const wiki = api.directory.entries.find((entry) => entry.id === WIKI.id) ?? {};
  Object.assign(wiki, { oauth2_rs_resource_indicators: resource });
  const grant = { ...makeGrant(100), resources: [resource] };
  const defaultGrant = {
    ...makeGrant(101, "active", DAVE, OTHER_REGISTRATION),
    unverified_label: "Default app",
  };
  mock.grants = [grant, defaultGrant];

  const panel = await visit(page);
  await appLink(panel).click();
  const main = page.getByRole("main");
  const approval = main
    .getByRole("listitem")
    .filter({ has: page.getByText(resource, { exact: true }) });
  await expect(approval).toContainText(`Only for this resource: ${resource}`);
  await expect(approval.getByText("Connected", { exact: true })).toBeVisible();
  await expect(approval.getByRole("link", { name: resource })).toHaveCount(0);

  // Something else blocks it.
  mock.grants = [{ ...grant, state: "blocked" }, defaultGrant];
  await visit(page);
  await expect(appLink(panel, "Default app")).toBeVisible();
  await expect(appLink(panel)).toHaveCount(0);
  const showEnded = panel.getByRole("checkbox", { name: "Show blocked and ended" });
  await showEnded.press("Space");
  await expect(appRow(page, panel).getByText("Blocked", { exact: true })).toBeVisible();
  await appLink(panel).click();
  await expect(approval.getByText("Blocked", { exact: true })).toBeVisible();
  await expect(approval).toContainText("It isn't allowed at the moment");
  await expect(approval).not.toContainText("The resource was removed");

  // The server doesn't allow a resource that is not in the list of the client.
  Object.assign(wiki, { oauth2_rs_resource_indicators: "https://api.example.test/" });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.reload();
  await expect(approval).toContainText(
    "The resource was removed from Team Wiki. To allow it again, add it under Advanced there.",
  );
  await checkAccessibility(page);

  // An approval for several is only blocked once none of them is left.
  const host = "mail.example.test";
  mock.grants = [{ ...grant, resources: [resource, host], state: "blocked" }, defaultGrant];
  await page.reload();
  const several = main.getByRole("listitem").filter({ hasText: "Only for these resources" });
  await expect(several).toContainText(`Only for these resources: ${resource}, ${host}`);
  await expect(several).toContainText("The resources were removed from Team Wiki.");
  Object.assign(wiki, { oauth2_rs_resource_indicators: host });
  await page.reload();
  await expect(several).toContainText("It isn't allowed at the moment");
  await expect(several).not.toContainText("The resources were removed");
  Object.assign(wiki, { oauth2_rs_resource_indicators: "https://api.example.test/" });
  mock.grants = [{ ...grant, state: "blocked" }, defaultGrant];

  // Somebody who can't see the list isn't told that it was removed.
  const { readable } = api.directory;
  api.directory.readable = ["class", "name", "displayname"];
  await page.reload();
  await expect(approval).toContainText("It isn't allowed at the moment");
  await expect(approval).not.toContainText("The resource was removed");
  api.directory.readable = readable;

  await visitApp(page, OTHER_REGISTRATION);
  await expect(main.getByText("Connected", { exact: true })).toBeVisible();
  await expect(main.getByText("Only for this resource")).toHaveCount(0);
});

test("a malformed page of apps is a failure and can be loaded again", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  mock.answerGrants = (_query, grants) => json({ grants: { ...grants, observed_at: "soon" } });
  const panel = await visit(page);
  await expect(alert(panel)).toBeVisible();
  await expect(panel).not.toContainText(NO_APPS);
  mock.answerGrants = undefined;
  await button(panel, "Try again").click();
  await expect(appLink(panel)).toBeVisible();
  await expect(alert(panel)).toHaveCount(0);
});

const disconnectDialog = (page: Page, name = "<Example client>") =>
  dialog(page, `Disconnect ${name}?`);
const confirm = (page: Page) => button(disconnectDialog(page), "Disconnect");
/** The button of the page, which opens the dialog. */
const disconnect = (page: Page) => button(page.getByRole("main"), "Disconnect");
const revocation = (...grants: string[]) => ({
  revoke_registration: { registration: REGISTRATION, reviewed: grants },
});

test("disconnects exactly the open approvals of every page and person", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  const initial = Array.from({ length: 100 }, (_, i) =>
    makeGrant(100 + i, i === 0 ? "pending" : "active"),
  );
  const blocked = makeGrant(200, "blocked", DAVE);
  const expired = makeGrant(201, "expired", DAVE);
  const revoked = makeGrant(202, "revoked", DAVE);
  const unrelated = {
    ...makeGrant(203, "active", DAVE, OTHER_REGISTRATION),
    unverified_label: "Second app",
  };
  mock.grants = [...initial, blocked, expired, revoked, unrelated];
  mock.answerGrants = (query, grants) =>
    json({ grants: { ...grants, observed_at: query.after ? OBSERVED_AT + 1 : OBSERVED_AT } });
  const reviewed = [...initial, blocked].map(({ grant }) => grant).toSorted();
  mock.answerCommand = () => {
    mock.grants = [
      ...initial.map((grant) => ({ ...grant, state: "revoked" as const, revoked_at: OBSERVED_AT })),
      expired,
      revoked,
      unrelated,
    ];
    return json({ revoked: { grants: reviewed.length, observed_at: OBSERVED_AT } });
  };

  // The filter of the list does not limit what is disconnected.
  const panel = await visit(page);
  await panel.getByRole("combobox", { name: "Person or app ID" }).fill(CAROL.name);
  await expect(appLink(panel, "Second app")).toHaveCount(0);
  await appLink(panel).click();
  await expect(disconnect(page)).toBeVisible();
  const before = mock.queries.length;
  await disconnect(page).click();
  const form = disconnectDialog(page);
  await expect(form).toContainText("2 people");
  await expect(form).toContainText("Those who are still allowed to connect apps");
  await expect(form.getByRole("listitem")).toHaveCount(101);
  await expect(form.getByRole("listitem").filter({ hasText: "dave" })).toHaveCount(1);
  await expect(form.getByRole("listitem").filter({ hasText: "dave" })).toContainText("Blocked");
  const last = initial.at(-1);
  if (!last) {
    throw new Error("Missing cursor grant");
  }
  const everything = {
    registration: REGISTRATION,
    person: null,
    include_inactive: true,
    after: null,
    limit: 100,
  };
  expect(mock.queries.slice(before)).toEqual([everything, { ...everything, after: cursor(last) }]);
  await confirm(page).click();
  await expect(form).toHaveCount(0);
  await expect(page.getByText("Ended", { exact: true })).toBeVisible();
  await expect(disconnect(page)).toHaveCount(0);
  expect(mock.commands).toEqual([revocation(...reviewed)]);
});

test("shows an app that is only blocked, and returns the focus on a phone", async ({
  page,
  api,
}) => {
  await page.setViewportSize(NARROW);
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [{ ...makeGrant(100, "blocked"), issued_at: OBSERVED_AT + 3600 }];
  const panel = await visit(page);
  await expect(panel).toContainText(NO_APPS);
  await panel.getByRole("checkbox", { name: "Show blocked and ended" }).check();
  await expect(appLink(panel)).toBeVisible();
  await checkAccessibility(page);
  await appLink(panel).click();
  const main = page.getByRole("main");
  await expect(main).toContainText("The app chose this name itself");
  await expect(main).toContainText("Blocked");
  await expect(main).toContainText("Last got access on");
  await checkAccessibility(page);

  await disconnect(page).focus();
  await page.keyboard.press("Enter");
  const form = disconnectDialog(page);
  await expect(confirm(page)).toBeEnabled();
  await expect
    .poll(() => form.evaluate((element) => element.contains(document.activeElement)))
    .toBe(true);
  await checkAccessibility(page);
  await page.keyboard.press("Escape");
  await expect(form).toHaveCount(0);
  await expect(disconnect(page)).toBeFocused();
  expect(mock.commands).toEqual([]);
});

test("the page of an app keeps what is technical out of the way", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100), makeGrant(101, "expired", DAVE)];
  const main = await visitApp(page);
  await expect(main.getByText(REGISTRATION, { exact: true })).toBeVisible();
  await expect(main.getByText(REPLICA, { exact: true })).toBeHidden();
  await button(main, "Technical details").click();
  await expect(main.getByText(REPLICA, { exact: true })).toBeVisible();
  await page.getByRole("banner").getByRole("link", { name: "Team Wiki" }).click();
  await expect(page.getByRole("tab", { name: TAB, selected: true })).toBeVisible();
});

for (const app of [OTHER_REGISTRATION, "not-an-id"]) {
  test(`says that there is no app with the ID ${app}`, async ({ page, api }) => {
    const mock = await mockRegistration(page, api.directory);
    mock.grants = [makeGrant(100)];
    const main = await visitApp(page, app);
    await expect(main).toContainText("App not found");
    await main.getByRole("link", { name: "Go to connected apps" }).click();
    await expect(page.getByRole("tab", { name: TAB, selected: true })).toBeVisible();
  });
}

for (const canRevoke of [false, undefined]) {
  test(`offers no way to disconnect when the right to is ${canRevoke === undefined ? "omitted" : "false"}`, async ({
    page,
    api,
  }) => {
    const mock = await mockRegistration(page, api.directory);
    mock.grants = [makeGrant(100)];
    mock.canRevoke = canRevoke;
    mock.answerGrants = (_query, grants) => json({ grants: { ...grants, partial: true } });
    const panel = await visit(page);
    await expect(panel).toContainText(
      "other people may still use one that is shown as blocked or ended",
    );
    await appLink(panel).click();
    await expect(page.getByRole("main")).toContainText("You can't disconnect this app");
    await expect(page.getByRole("main")).toContainText("other people may use it too");
    await expect(disconnect(page)).toHaveCount(0);
    expect(mock.commands).toEqual([]);
  });
}

const driftCases = {
  replica: (grants: GrantPage, _after: Cursor) => ({ ...grants, replica: OTHER_REPLICA }),
  count: (grants: GrantPage, _after: Cursor) => ({
    ...grants,
    registrations: grants.registrations.map((summary) => ({
      ...summary,
      grants: summary.grants + 1,
    })),
  }),
  duplicate: (grants: GrantPage, after: Cursor) => ({
    ...grants,
    grants: [{ ...makeGrant(100), ...after }, ...grants.grants.slice(1)],
  }),
  cursor: (grants: GrantPage, after: Cursor) => ({ ...grants, next: after }),
  partial: (grants: GrantPage, _after: Cursor) => ({ ...grants, partial: true }),
};

for (const [kind, drift] of Object.entries(driftCases)) {
  test(`can't disconnect when something changes between pages (${kind})`, async ({ page, api }) => {
    const mock = await mockRegistration(page, api.directory);
    mock.grants = Array.from({ length: 101 }, (_, i) => makeGrant(100 + i));
    await visitApp(page);
    await expect(disconnect(page)).toBeVisible();
    mock.answerGrants = (query, grants) =>
      json({ grants: query.after ? drift(grants, query.after) : grants });
    const before = mock.queries.length;
    await disconnect(page).click();
    const form = disconnectDialog(page);
    await expect(alert(form)).toContainText("Something changed after you opened this");
    await expectOver(form);
    expect(mock.queries.slice(before)).toHaveLength(2);
    expect(mock.commands).toEqual([]);
  });
}

test("a changed set needs another dialog before another attempt", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  const first = makeGrant(100);
  const added = makeGrant(101, "blocked", DAVE);
  mock.grants = [first];
  mock.answerCommand = () => {
    mock.grants = [first, added];
    return json("invalidstate", 409);
  };
  await visitApp(page);
  await disconnect(page).click();
  const form = disconnectDialog(page);
  await expect(form).toContainText("1 person");
  await confirm(page).click();
  await expect(alert(form)).toContainText("Something changed after you opened this");
  await expectOver(form);
  expect(mock.commands).toEqual([revocation(first.grant)]);

  await button(form, "Close").click();
  await disconnect(page).click();
  await expect(form).toContainText("2 people");
  await expect(form.getByRole("listitem").filter({ hasText: "dave" })).toBeVisible();
  await expect(confirm(page)).toBeEnabled();
  expect(mock.commands).toHaveLength(1);
});

test("a denied attempt is not repeated, and the page shows the lost right", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  const existing = makeGrant(100);
  mock.grants = [existing];
  mock.answerCommand = () => {
    mock.canRevoke = false;
    return json("accessdenied", 403);
  };
  await visitApp(page);
  await disconnect(page).click();
  await confirm(page).click();
  const form = disconnectDialog(page);
  await expect(alert(form)).toContainText("You don't have permission to disconnect this app.");
  await expectOver(form);
  await button(form, "Close").click();
  await expect(disconnect(page)).toHaveCount(0);
  await expect(page.getByRole("main")).toContainText(CAROL.name);
  expect(mock.commands).toEqual([revocation(existing.grant)]);
});

for (const answer of [
  "network loss",
  "malformed success",
  "another count",
  "server error",
] as const) {
  test(`does not say that an app is disconnected after ${answer}`, async ({ page, api }) => {
    const mock = await mockRegistration(page, api.directory);
    const existing = makeGrant(100);
    mock.grants = [existing];
    const answers = {
      "network loss": unreachable,
      "malformed success": json({ revoked: { grants: "one" } }),
      "another count": json({ revoked: { grants: 2, observed_at: OBSERVED_AT } }),
      "server error": json("backend", 500),
    };
    mock.answerCommand = () => {
      mock.grants = [{ ...existing, state: "revoked", revoked_at: OBSERVED_AT }];
      return answers[answer];
    };
    await visitApp(page);
    await disconnect(page).click();
    await confirm(page).click();
    const form = disconnectDialog(page);
    await expect(form).toContainText(`${UNCONFIRMED} the app was disconnected.`);
    await expectOver(form);
    await expect(page.locator("output").filter({ hasText: "Disconnected" })).toHaveCount(0);
    await button(form, "Close").click();
    // The page shows what the server says now.
    await expect(page.getByText("Ended", { exact: true })).toBeVisible();
    expect(mock.commands).toEqual([revocation(existing.grant)]);
  });
}

test("says that an app was disconnected even if the user can't see it afterwards", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  mock.answerCommand = () => {
    mock.answerGrants = () => json("accessdenied", 403);
    return json({ revoked: { grants: 1, observed_at: OBSERVED_AT } });
  };
  await visitApp(page);
  await disconnect(page).click();
  await confirm(page).click();
  await expect(page.locator("output").filter({ hasText: "Disconnected" })).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("App not found", { exact: true })).toBeVisible();
  await expect(page.getByRole("main")).not.toContainText(CAROL.name);
  expect(mock.commands).toHaveLength(1);
});

test("does not show again what a later search shows as lost", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  const panel = await visit(page);
  await expect(appLink(panel)).toBeVisible();
  mock.grants = [];
  const search = panel.getByRole("combobox", { name: "Person or app ID" });
  await search.fill(CAROL.name);
  await expect(panel).toContainText(`No connected apps to show for ${CAROL.displayname}.`);
  mock.answerGrants = () => json("backend", 500);
  await search.fill("");
  await search.press("Escape");
  await expect(alert(panel)).toBeVisible();
  await expect(appLink(panel)).toHaveCount(0);
});

test("hides who loses access if the server refuses this and the page", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  const existing = makeGrant(100);
  mock.grants = [existing];
  mock.answerCommand = () => {
    mock.answerGrants = () => json("accessdenied", 403);
    return json("accessdenied", 403);
  };
  await visitApp(page);
  await disconnect(page).click();
  await confirm(page).click();
  const form = dialog(page, "Disconnect this app?");
  await expect(form).toContainText("You don't have permission to disconnect this app.");
  await expect(form.getByRole("listitem")).toHaveCount(0);
  await expectOver(form);
  expect(mock.commands).toEqual([revocation(existing.grant)]);
});

test("disconnects nobody if the page loads something else after the click", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  await visitApp(page);
  await disconnect(page).click();
  const form = disconnectDialog(page);
  await expect(form.getByRole("listitem")).toHaveCount(1);
  // The check of the session takes a while.
  const { session } = api;
  const asked = Promise.withResolvers<void>();
  const answer = Promise.withResolvers<void>();
  api.session = async (route) => {
    asked.resolve();
    await answer.promise;
    return session(route);
  };
  await confirm(page).click();
  await asked.promise;
  mock.grants = [makeGrant(100), makeGrant(101)];
  const before = mock.queries.length;
  const loaded = page.waitForResponse((response) => response.url().endsWith("/_query"));
  await page.evaluate(returnToPage);
  await loaded;
  await page.evaluate(() => new Promise(requestAnimationFrame));
  expect(mock.queries.length).toBeGreaterThan(before);
  answer.resolve();
  await expect(form).toContainText(LOOK_AGAIN);
  await expectOver(form);
  expect(mock.commands).toEqual([]);
});

test("nothing shows again who loses access once the page was refused", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  await visitApp(page);
  await disconnect(page).click();
  await expect(disconnectDialog(page).getByRole("listitem")).toHaveCount(1);
  for (const answer of [json("accessdenied", 403), unreachable, undefined]) {
    mock.answerGrants = answer && (() => answer);
    const before = mock.queries.length;
    await page.evaluate(returnToPage);
    await expect.poll(() => mock.queries.length).toBeGreaterThan(before);
    await page.waitForLoadState("networkidle");
    const form = dialog(page, "Disconnect this app?");
    await expect(form).toContainText(LOOK_AGAIN);
    await expect(form.getByRole("listitem")).toHaveCount(0);
    await expectOver(form);
  }
  expect(mock.commands).toEqual([]);
});

test("keeps an unknown result if the app is gone by then", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  const existing = makeGrant(100);
  mock.grants = [existing];
  mock.answerCommand = () => {
    mock.grants = [];
    return unreachable;
  };
  await visitApp(page);
  await disconnect(page).click();
  await confirm(page).click();
  await expect(page.getByText("App not found", { exact: true })).toBeAttached();
  const form = dialog(page, "Disconnect this app?");
  await expect(form).toContainText(`${UNCONFIRMED} the app was disconnected.`);
  await expect(form.getByRole("listitem")).toHaveCount(0);
  await expectOver(form);
  await button(form, "Close").click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(mock.commands).toEqual([revocation(existing.grant)]);
});

test("hides who loses access when the user can't see all of them any more", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100), makeGrant(101, "active", DAVE)];
  await visitApp(page);
  await disconnect(page).click();
  await expect(confirm(page)).toBeEnabled();
  mock.grants = [makeGrant(100)];
  await page.evaluate(returnToPage);
  const form = dialog(page, "Disconnect this app?");
  await expect(form).toContainText(LOOK_AGAIN);
  await expect(form).not.toContainText(DAVE.name);
  await expectOver(form);
  expect(mock.commands).toEqual([]);
});

test("asks for another look if somebody else approved the app meanwhile", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  await visitApp(page);
  // The dialog knows of this one before the page does.
  mock.grants = [makeGrant(100), makeGrant(101)];
  await disconnect(page).click();
  const form = disconnectDialog(page);
  await expect(form.getByRole("listitem")).toHaveCount(2);
  await expect(confirm(page)).toBeEnabled();
  mock.grants = [makeGrant(100), makeGrant(101), makeGrant(102, "active", DAVE)];
  await page.evaluate(returnToPage);
  await expect(page.getByRole("dialog")).toContainText(LOOK_AGAIN);
  await expectOver(page.getByRole("dialog"));

  // It stays so if the server says again what it did at first.
  mock.grants = [makeGrant(100), makeGrant(101)];
  const before = mock.queries.length;
  await page.evaluate(returnToPage);
  await expect.poll(() => mock.queries.length).toBeGreaterThan(before);
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("dialog")).toContainText(LOOK_AGAIN);
  await expectOver(page.getByRole("dialog"));
  expect(mock.commands).toEqual([]);
});

test("asks for another look if the page can't tell who approved the app", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = Array.from({ length: 101 }, (_, index) => makeGrant(100 + index));
  await visitApp(page);
  await disconnect(page).click();
  await expect(confirm(page)).toBeEnabled();
  mock.answerGrants = (query, grants) =>
    json({ grants: query.after ? { ...grants, replica: OTHER_REPLICA } : grants });
  await page.evaluate(returnToPage);
  const form = page.getByRole("dialog");
  // The page tries this three times.
  await expect(form).toContainText(LOOK_AGAIN, { timeout: 15_000 });
  await expectOver(form);
  expect(mock.commands).toEqual([]);
});

test("the page doesn't show more people than the look at who loses access", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100), makeGrant(101, "active", DAVE)];
  await visitApp(page);
  const main = page.getByRole("main");
  await expect(main).toContainText(DAVE.name);

  // The page loads again, but gets its answer late.
  const pending = Promise.withResolvers<void>();
  const count = mock.queries.length;
  mock.answerGrants = (_query, grants) => async (route) => {
    await pending.promise;
    return json({ grants })(route);
  };
  await page.evaluate(returnToPage);
  await expect.poll(() => mock.queries.slice(count)).toContainEqual(expect.any(Object));
  mock.answerGrants = undefined;
  mock.grants = [makeGrant(100)];
  await disconnect(page).click();
  const form = disconnectDialog(page);
  await expect(form).toContainText("1 person");
  await expect(confirm(page)).toBeEnabled();
  pending.resolve();
  await button(form, "Cancel").click();
  await expect(main).toContainText(CAROL.name);
  await expect(main).not.toContainText(DAVE.name);
});

test("a refused look at who loses access hides what the page had", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  await visitApp(page);
  await expect(page.getByRole("main")).toContainText(CAROL.name);
  let isRefused = false;
  mock.answerGrants = () => {
    // The page doesn't get an answer afterwards.
    const answer = isRefused ? unreachable : json("accessdenied", 403);
    isRefused = true;
    return answer;
  };
  await disconnect(page).click();
  const form = page.getByRole("dialog");
  await expectOver(form);
  await expect(form).not.toContainText("<Example client>");
  await button(form, "Close").click();
  await expect(page.getByRole("main")).not.toContainText(CAROL.name);
  expect(mock.commands).toEqual([]);
});

test("does not call an app ended that people who are not visible can still use", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100, "expired")];
  mock.answerGrants = (_query, grants) => json({ grants: { ...grants, partial: true } });
  await visitApp(page);
  await expect(page.getByRole("main")).toContainText("other people may use it too");
  await expect(page.getByText("Ended", { exact: true })).toHaveCount(0);
});

test("does not call an app disconnected if this server had nothing to end", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  const existing = makeGrant(100);
  mock.grants = [existing];
  mock.answerCommand = () => {
    return json({ revoked: { grants: 0, observed_at: OBSERVED_AT } });
  };
  await visitApp(page);
  await disconnect(page).click();
  await confirm(page).click();
  await expect(disconnectDialog(page)).toHaveCount(0);
  await expect(page.getByText("Nothing was left to disconnect")).toBeVisible();
  // The page shows what the server says, which is that the app is still connected.
  await expect(disconnect(page)).toBeVisible();
  expect(mock.commands).toEqual([revocation(existing.grant)]);
});

test("locking discards who loses access, and unlocking reads it again without sending it", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  api.login.unlockMethod = "password";
  await visitApp(page);
  await disconnect(page).click();
  const form = disconnectDialog(page);
  await expect(confirm(page)).toBeEnabled();
  await expect(form).toContainText("1 person");

  api.lock();
  await page.evaluate(returnToPage);
  await expect(form).toContainText("You see who loses access after you unlock.");
  await expect(form.getByRole("listitem")).toHaveCount(0);
  await expect(confirm(page)).toHaveCount(0);
  mock.grants = [makeGrant(100), makeGrant(101, "active", DAVE)];
  await button(form, "Unlock editing").click();
  await unlockEditing(page);
  await expect(form).toContainText("2 people");
  await expect(confirm(page)).toBeEnabled();
  expect(mock.commands).toEqual([]);
});

for (const [result, isUnlocked] of [
  ["confirmed", false],
  ["confirmed", true],
  ["unknown", false],
  ["unknown", true],
] as const) {
  const then = isUnlocked ? "locks and unlocks" : "locks";
  test(`shows the ${result} result if editing ${then} while the server works on it`, async ({
    page,
    api,
  }) => {
    const mock = await mockRegistration(page, api.directory);
    const grant = makeGrant(100);
    mock.grants = [grant];
    const pending = Promise.withResolvers<void>();
    mock.answerCommand = () => async (route) => {
      await pending.promise;
      mock.grants = [{ ...grant, state: "revoked", revoked_at: OBSERVED_AT }];
      return result === "confirmed"
        ? json({ revoked: { grants: 1, observed_at: OBSERVED_AT } })(route)
        : unreachable(route);
    };
    await visitApp(page);
    await disconnect(page).click();
    await confirm(page).click();
    const form = disconnectDialog(page);
    try {
      await expect.poll(() => mock.commands.length).toBe(1);
      api.lock();
      await page.evaluate(returnToPage);
      // Nobody can see it or send it again, but the result is still to come.
      await expect(form).toContainText("Waiting for the server to confirm this.");
      await expect(form.getByRole("listitem")).toHaveCount(0);
      await expect(confirm(page)).toHaveCount(0);
      await page.keyboard.press("Escape");
      await expect(form).toBeVisible();
      if (isUnlocked) {
        // Another tab can do that.
        api.unlock();
        await page.evaluate(returnToPage);
        await expect(page.getByText("Editing unlocked").first()).toBeAttached();
        await expect(form).toContainText("Waiting for the server to confirm this.");
        await expect(form.getByRole("listitem")).toHaveCount(0);
      }
    } finally {
      pending.resolve();
    }
    if (result === "confirmed") {
      await expect(form).toHaveCount(0);
      await expect(page.locator("output").filter({ hasText: "Disconnected" })).toBeVisible();
    } else {
      await expect(form).toContainText(`${UNCONFIRMED} the app was disconnected.`);
      await expectOver(form);
      await button(form, "Close").click();
    }
    await expect(page.getByText("Ended", { exact: true })).toBeVisible();
    expect(mock.commands).toEqual([revocation(grant.grant)]);
  });
}

test("switching accounts discards the dialog and what the previous account saw", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  await visitApp(page);
  await disconnect(page).click();
  await expect(confirm(page)).toBeEnabled();

  mock.grants = [{ ...makeGrant(101, "active", DAVE), unverified_label: "Second app" }];
  // Keep the replacement account elevated to isolate the account check from the lock check.
  api.session = json({ ...BOB, privilege: unlockedSession().privilege });
  await page.evaluate(returnToPage);
  await expect(page.getByText(BOB.spn, { exact: true })).toBeAttached();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  const main = page.getByRole("main");
  await expect(main).toContainText("Second app");
  await expect(main).toContainText(DAVE.name);
  await expect(main).not.toContainText(CAROL.name);
  expect(mock.commands).toEqual([]);
});

test("switching accounts shows only what the other account can see in the list", async ({
  page,
  api,
}) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  const panel = await visit(page);
  await expect(appLink(panel)).toBeVisible();
  mock.grants = [
    { ...makeGrant(101, "active", DAVE, OTHER_REGISTRATION), unverified_label: "Second app" },
  ];
  api.session = json({ ...BOB, privilege: unlockedSession().privilege });
  await page.evaluate(returnToPage);
  await expect(page.getByText(BOB.spn, { exact: true })).toBeAttached();
  await page.getByRole("tab", { name: "Connected apps" }).click();
  await expect(appLink(panel, "Second app")).toBeVisible();
  await expect(appLink(panel)).toHaveCount(0);
  await expect(panel).not.toContainText(CAROL.name);
});

test("switching accounts discards an unknown result", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  mock.answerCommand = () => unreachable;
  await visitApp(page);
  await disconnect(page).click();
  await confirm(page).click();
  await expect(disconnectDialog(page)).toContainText(`${UNCONFIRMED} the app was disconnected.`);
  api.session = json({ ...BOB, privilege: unlockedSession().privilege });
  await page.evaluate(returnToPage);
  await expect(page.getByText(BOB.spn, { exact: true })).toBeAttached();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText(UNCONFIRMED)).toHaveCount(0);
  expect(mock.commands).toHaveLength(1);
});

test("loading the page again discards the dialog", async ({ page, api }) => {
  const mock = await mockRegistration(page, api.directory);
  mock.grants = [makeGrant(100)];
  await visitApp(page);
  await disconnect(page).click();
  await expect(confirm(page)).toBeEnabled();
  await page.reload();
  await expect(disconnect(page)).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(mock.commands).toEqual([]);
});
