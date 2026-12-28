import type { Page } from "@playwright/test";
import type { Accounts } from "../../dev/accounts.ts";
import { CLIENT_ORIGIN, LOCK_PORT, SERVER_ROLE, type Login } from "../../dev/settings.ts";
import type { Status, Summary } from "../../src/api/scimOutbound.ts";
import { expect, logins, returnToPage, test, uniqueName } from "./accounts.ts";
import { button, enterUsername, expectSignedIn, field, heading, signIn, unlock } from "./pages.ts";

test.describe.configure({ mode: "serial" });
test.use({ trace: "off" });
// The last test lets every member of `idm_admins` manage destinations. If that stayed after a failure,
// the first one would fail too when they are tried again.
test.afterEach(({ administrator }) =>
  administrator.removeFromGroup({ username: "idm_admins" }, "idm_scim_admins"),
);

const api = "/v1/scim_outbound";
const headers = { Origin: CLIENT_ORIGIN, "Content-Type": "application/json" };
const POLICY = {
  username_format: "email",
  allowed_domains: ["example.com"],
  email_mode: "managed_aliases",
  one_per_person_per_domain: true,
};

const query = (page: Page, destination: string, body: string) =>
  page.request.post(`${api}/${destination}/_query`, { headers, data: JSON.stringify(body) });

async function readStatus(page: Page, destination: string): Promise<Status> {
  const response = await query(page, destination, "status");
  expect(response.status()).toBe(200);
  return (await response.json()).status;
}

async function readList(page: Page): Promise<Summary[]> {
  const response = await page.request.get(api);
  expect(response.status()).toBe(200);
  return (await response.json()).destinations;
}

async function signOut(page: Page) {
  await button(page, "Sign out").click();
  await expect(page.getByRole("heading", { name: "You're signed out" })).toBeVisible();
}

const menuLink = (page: Page, name: string) =>
  page.getByRole("navigation").getByRole("link", { name, exact: true });

/** Create a destination that has a rule, and return what could show that it exists. */
async function createDestination(administrator: Accounts) {
  const name = uniqueName();
  const endpoint = `https://${name.replace("_", "-")}.example.com/scim/v2`;
  const policy = {
    username_format: "unrestricted",
    allowed_domains: [],
    email_mode: "contacts",
    one_per_person_per_domain: false,
  };
  const { destination, revision } = await administrator.changeProvisioning({
    command: { create: { name, endpoint, policy } },
  });
  const rule = crypto.randomUUID();
  const saved = {
    name: `${name}_rule`,
    sources: [],
    primary: { Template: "{name}" },
    aliases: {},
    display_mapping: null,
    display_ownership: "Authoritative",
    display_name: true,
    retired: false,
  };
  await administrator.changeProvisioning({
    destination,
    command: {
      apply: {
        proposal: { revision, rules: { [rule]: saved }, loss_threshold: null },
        confirmation: null,
      },
    },
  });
  return { destination, name, endpoint, path: `/ui/provisioning/${destination}`, rule };
}

/** Sign in to another account after signing out, without loading the client again. */
async function signInAgain(page: Page, { username, password }: Login) {
  await signOut(page);
  await page.getByRole("link", { name: "Sign in again" }).click();
  await enterUsername(page, username);
  await field(page, "Password").fill(password);
  await button(page, "Sign in").click();
  await expect(page.getByText(`${username}@localhost`, { exact: true })).toBeAttached();
}

test("only those who can manage destinations are offered them", async ({
  page,
  accounts,
  administrator: domainAdministrator,
}) => {
  const { destination, name, endpoint, path, rule } = await createDestination(domainAdministrator);
  const [person, manager, member] = [
    await accounts.createWithPassword(uniqueName(), "Ordinary Person"),
    await accounts.createWithPassword(uniqueName(), "People Administrator"),
    await accounts.createWithPassword(uniqueName(), "Provisioning Administrator"),
  ];
  await accounts.addToGroup(manager, "idm_admins");
  await domainAdministrator.addToGroup(member, "idm_scim_admins");

  const isLoaded = (context: Page) =>
    context.waitForResponse((response) => response.url().endsWith("/v1/self/_administration"));
  const provisioning = menuLink(page, "Provisioning");

  let loaded = isLoaded(page);
  await signIn(page, member);
  expect((await (await loaded).json()).scim_outbound).toEqual({ view: true, create: true });
  await provisioning.click();
  // The session is still locked.
  await expect(button(page, "Unlock editing")).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: name })).toContainText(endpoint);
  await page.getByRole("link", { name, exact: true }).click();
  await expect(heading(page)).toHaveText(name);
  await expect(page.getByRole("main")).toContainText(endpoint);

  // Nothing of an earlier user stays, although the client is not loaded again.
  await page.evaluate(() => document.documentElement.setAttribute("data-same-page", ""));
  loaded = isLoaded(page);
  await signInAgain(page, manager);
  expect((await (await loaded).json()).scim_outbound).toEqual({ view: false, create: false });
  await expect(heading(page)).toHaveText("Destination not found");
  await expect(menuLink(page, "People")).toBeVisible();
  await expect(provisioning).toHaveCount(0);
  await signInAgain(page, member);
  await expect(heading(page)).toHaveText(name);
  await expect(provisioning).toBeVisible();
  loaded = isLoaded(page);
  await signInAgain(page, person);
  expect((await (await loaded).json()).scim_outbound).toEqual({ view: false, create: false });
  await expect(heading(page)).toHaveText("Destination not found");
  await expect(provisioning).toHaveCount(0);
  await signInAgain(page, member);
  await expect(provisioning).toBeVisible();

  // The same if somebody signs in to another account in another tab.
  const tab = await page.context().newPage();
  await tab.goto("/ui/");
  await signInAgain(tab, person);
  loaded = isLoaded(page);
  await page.evaluate(returnToPage);
  await expect(page.getByText(`${person.username}@localhost`, { exact: true })).toBeAttached();
  await loaded;
  await expect(heading(page)).toHaveText("Destination not found");
  await expect(provisioning).toHaveCount(0);
  await expect(page.locator("html[data-same-page]")).toHaveCount(1);

  // Opening the addresses shows and sends nothing about the destination.
  for (const user of [person, manager]) {
    if (user === manager) {
      await signInAgain(page, manager);
    }
    for (const [address, refusal] of [
      ["/ui/provisioning", "You can't view destinations"],
      [path, "Destination not found"],
      [`${path}/rules/${rule}`, "Destination not found"],
    ] as const) {
      loaded = isLoaded(page);
      await page.goto(address);
      await loaded;
      await expect(page.getByRole("heading", { name: refusal })).toBeVisible();
      await expect(menuLink(page, "Profile")).toBeVisible();
      await expect(provisioning).toHaveCount(0);
      await expect(button(page, "New destination")).toHaveCount(0);
      await expect(page.locator("body")).not.toContainText(name);
    }
    expect(await readList(page)).toEqual([]);
    for (const kind of ["status", "details", "preview_enable"]) {
      expect((await query(page, destination, kind)).status()).toBe(404);
    }
  }
});

test("someone who can't manage destinations any more isn't offered them", async ({
  page,
  accounts,
  administrator: domainAdministrator,
}) => {
  const member = await accounts.createWithPassword(uniqueName(), "Former Administrator");
  await domainAdministrator.addToGroup(member, "idm_scim_admins");
  await page.clock.install();
  await signIn(page, member);
  await expect(menuLink(page, "Provisioning")).toBeVisible();
  await domainAdministrator.removeFromGroup(member, "idm_scim_admins");
  expect(await readList(page)).toEqual([]);
  // The page stays in front, and the user doesn't touch it.
  await page.clock.fastForward(60_000);
  await expect(menuLink(page, "Provisioning")).toHaveCount(0);
  await expectSignedIn(page, member.username);
});

test("shows whose account needs attention, also while editing is locked", async ({
  browser,
  page,
  accounts,
  administrator: domainAdministrator,
}) => {
  test.skip(SERVER_ROLE === "ReadOnlyReplica", "A read-only replica never sends changes");
  const main = page.getByRole("main");
  const createOperator = async () => {
    const operator = await accounts.createWithPassword(uniqueName(), "Synthetic Operator");
    await accounts.addToGroup(operator, "idm_people_admins");
    await domainAdministrator.addToGroup(operator, "idm_scim_admins");
    return operator;
  };
  const [approver, viewer] = [await createOperator(), await createOperator()];
  const person = await accounts.create(uniqueName(), "Held Person");

  const context = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: CLIENT_ORIGIN });
  const approving = await context.newPage();
  await signIn(approving, approver);
  const send = async (from: Page, destination: string | null, command: unknown) => {
    const response = await from.request.post(api, {
      headers,
      data: JSON.stringify({ destination, command }),
    });
    expect(response.status(), await response.text()).toBe(200);
    return response.json();
  };
  await approving.goto("/ui/provisioning");
  await button(approving, "Unlock editing").click();
  await unlock(approving, approver);
  const {
    applied: { destination },
  } = await send(approving, null, {
    create: {
      name: "Attention",
      endpoint: `https://127.0.0.1:${LOCK_PORT}/scim/v2`,
      policy: POLICY,
    },
  });
  const { uuid } = await (
    await approving.request.get(`/scim/v1/Person/${person.username}`, { headers })
  )
    .json()
    .then((entry: { id: string }) => ({ uuid: entry.id }));
  const rule = crypto.randomUUID();
  const revisionOf = async (from: Page) => (await readStatus(from, destination)).revision;
  await send(approving, destination, {
    apply: {
      proposal: {
        revision: await revisionOf(approving),
        rules: {
          [rule]: {
            name: "Staff",
            sources: [{ Person: uuid }],
            primary: { Template: "{name}@example.com" },
            display_name: true,
            display_mapping: null,
            display_ownership: "Authoritative",
            aliases: {},
            retired: false,
          },
        },
        loss_threshold: null,
      },
      confirmation: null,
    },
  });
  await send(approving, destination, {
    set_credential: { revision: await revisionOf(approving), token: "synthetic-token" },
  });
  await approving.goto(`/ui/provisioning/${destination}`);
  await button(approving, "Use this server").click();
  const inDialog = (from: Page, name: string) =>
    from.getByRole("dialog").getByRole("button", { name, exact: true });
  await inDialog(approving, "Use this server").click();
  await button(approving, "Turn on").click();
  await inDialog(approving, "Turn on").click();
  await button(approving, "Pause").click();
  await inDialog(approving, "Pause").click();
  await expect(button(approving, "Resume")).toBeVisible();

  // Nobody approves the rule any more, which is known without an answer from the application.
  await domainAdministrator.removeFromGroup(approver, "idm_scim_admins");
  await context.close();
  await signIn(page, viewer);
  await page.goto(`/ui/provisioning/${destination}`);
  await button(page, "Resume").click();
  await unlock(page, viewer);
  await inDialog(page, "Resume").click();
  await expect
    .poll(async () => (await readStatus(page, destination)).health?.held, { timeout: 30_000 })
    .toBe(1);
  const row = main.getByRole("listitem");
  const text =
    /^Held PersonRule Staff\. It isn't certain whether a rule covers them\..*Update now$/;
  await page.reload();
  await expect(page.getByRole("heading", { name: "Needs attention 1" })).toBeVisible();
  await expect(row).toHaveText(text);

  // A new session is locked.
  await signOut(page);
  await signIn(page, viewer);
  await page.goto(`/ui/provisioning/${destination}`);
  await expect(button(page, "Unlock editing")).toBeVisible();
  await expect(row).toHaveText(text);
});

test("members of idm_scim_admins can manage a destination, and others cannot", async ({
  page,
  accounts,
  administrator: domainAdministrator,
}) => {
  // The README says how to run this. No application answers, so nobody gets an account.
  test.skip(process.env["SCIM_OUTBOUND_REHEARSAL"] !== "1", "Only runs on request");
  const { administrator, person } = logins();
  const dialog = page.getByRole("dialog");
  const inDialog = (name: string) => dialog.getByRole("button", { name, exact: true });
  const link = page.getByRole("link", { name: "Provisioning", exact: true }).first();
  const tab = (name: string) => page.getByRole("tab", { name, exact: true });
  const main = page.getByRole("main");
  // The harness holds this loopback port and closes every incoming connection.
  const endpoint = `https://127.0.0.1:${LOCK_PORT}/scim/v2`;

  // By default this administrator is not a member, and can't join.
  await signIn(page, administrator);
  await expect(page.getByRole("link", { name: "People", exact: true }).first()).toBeVisible();
  await expect(link).toHaveCount(0);
  expect(await readList(page)).toEqual([]);
  const post = async (url: string, data: unknown) =>
    (await page.request.post(url, { headers, data: JSON.stringify(data) })).status();
  const creation = { destination: null, command: { create: { endpoint, policy: POLICY } } };
  expect(await post(api, creation)).toBe(403);
  const members = "/v1/group/idm_scim_admins/_attr/member";
  expect(await post(members, ["idm_admins"])).toBe(403);
  await signOut(page);
  await domainAdministrator.addToGroup({ username: "idm_admins" }, "idm_scim_admins");

  await signIn(page, administrator);
  await link.click();
  await button(page, "New destination").click();
  await field(page, "Name").fill("Rehearsal");
  await field(page, "SCIM address").fill(endpoint);
  await dialog.getByLabel("Usernames there").selectOption("Email addresses");
  await field(page, "Allowed domains").fill("example.com");
  await dialog.getByLabel("Extra addresses").selectOption("Managed here");
  await dialog.getByLabel("Accounts for one person").selectOption("At most one in each domain");
  await inDialog("Create").click();
  await expect(heading(page)).toHaveText("Rehearsal");
  const path = new URL(page.url()).pathname;
  const destination = path.split("/").at(-1) ?? "";
  const turnOn = button(page, "Turn on");
  expect(await readStatus(page, destination)).toMatchObject({
    name: "Rehearsal",
    endpoint,
    policy: POLICY,
  });

  await button(page, "Add token").click();
  await dialog.getByLabel("Where the token comes from").selectOption("Generate one here");
  await expect(dialog.getByText(/^[\w-]{43}$/)).toBeVisible();
  await inDialog("Save").click();
  await expect(dialog).toHaveCount(0);
  await button(page, "Add rule").click();
  await field(page, "Name").fill("Staff");
  await inDialog("Create").click();
  await expect(heading(page)).toHaveText("Staff");
  const rulePath = new URL(page.url()).pathname;
  const rule = rulePath.split("/").at(-1) ?? "";
  await button(page, "Add").click();
  await field(page, "Name").fill("nobody");
  await inDialog("Add").click();
  await expect(dialog).toContainText("No person or group has this name.");
  await field(page, "Name").fill("");
  await field(page, "Name").click();
  await page.getByRole("option", { name: "Alice" }).click();
  await expect(field(page, "Name")).toHaveValue(person.username);
  await inDialog("Add").click();
  await expect(dialog).toHaveCount(0);
  await expect(main.getByRole("link", { name: "Alice" })).toBeVisible();
  await button(page, "Add address").click();
  // People can change their name, and could take somebody else's address with it.
  await field(page, "Address").fill("help.{name}@example.com");
  await inDialog("Add").click();
  await expect(dialog).toContainText("uses a value that people can change themselves");
  await field(page, "Address").fill("office@example.com");
  await dialog.getByLabel("Who gets it").selectOption("Only members of one group");
  await field(page, "Group").fill("idm_all_acc");
  await page.getByRole("option", { name: "idm_all_accounts" }).click();
  await inDialog("Add").click();
  await expect(dialog).toHaveCount(0);
  await expect(main).toContainText("office@example.comOnly members of idm_all_accounts.");
  await page.goto(path);
  await expect(turnOn).toHaveCount(0);
  await button(page, "Use this server").click();
  await inDialog("Use this server").click();
  await expect(turnOn).toBeVisible();

  await tab("Connection").click();
  await button(page, "Edit").click();
  await field(page, "Name").fill("Renamed");
  await button(page, "Save").click();
  await expect(heading(page)).toHaveText("Renamed");
  await expect(main).toContainText("Allowed domainsexample.com");

  const beforeDomains = await readStatus(page, destination);
  await button(page, "Change allowed domains").click();
  await expect(field(page, "Allowed domains")).toHaveValue("example.com");
  await field(page, "Allowed domains").fill("example.com, example.org");
  await inDialog("Continue").click();
  await expect(dialog).toContainText("Addedexample.org");
  await expect(dialog).toContainText("No account in Renamed changes.");
  expect(await readStatus(page, destination)).toEqual(beforeDomains);
  await inDialog("Change").click();
  await expect(dialog).toHaveCount(0);
  await expect(main).toContainText("Allowed domainsexample.com, example.org");

  const before = await readStatus(page, destination);
  expect(before).toMatchObject({ enabled: false, configured: true, local_activation: "active" });
  expect(before.policy).toEqual({ ...POLICY, allowed_domains: ["example.com", "example.org"] });
  expect(before.revision).not.toBe(beforeDomains.revision);
  expect(before.rules).toEqual(beforeDomains.rules);
  expect(await readList(page)).toContainEqual({
    destination,
    name: "Renamed",
    revision: before.revision,
    enabled: false,
    paused: false,
    endpoint,
    designation: before.designation,
    local_activation: "active",
    health: before.health,
  });
  expect(before).toMatchObject({ active_people: 0, active_accounts: { [rule]: 0 } });
  const command = {
    enable: { revision: before.revision, generation: before.designation!.generation },
  };
  await signOut(page);
  // Other tests enter wrong passwords for Alice, which lock that account for a moment.
  const outsider = await accounts.createWithPassword(uniqueName(), "Synthetic Person");
  await signIn(page, outsider);
  await expect(link).toHaveCount(0);
  await page.goto(path);
  await expect(heading(page)).toHaveText("Destination not found");
  expect(await readList(page)).toEqual([]);
  for (const kind of ["status", "details", "preview_enable"]) {
    expect((await query(page, destination, kind)).status()).toBe(404);
  }
  // The page offers this person nothing. Send the same request from their browser session, to
  // exercise the server's independent checks before and after they unlock editing.
  const attempt = () =>
    page.evaluate(
      async ({ url, body }) => {
        const response = await fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        return response.status;
      },
      { url: api, body: { destination, command } },
    );
  expect(await attempt()).toBe(403);
  await button(page, "Unlock editing").click();
  await unlock(page, outsider);
  await expect(heading(page)).toHaveText("Destination not found");
  expect(await attempt()).toBe(404);

  await signOut(page);
  await signIn(page, administrator);
  expect(await readStatus(page, destination)).toEqual(before);
  await page.goto(path);
  await turnOn.click();
  await expect(dialog).toContainText("1 account is created");
  await expect(dialog.getByRole("listitem")).toContainText("Alice");
  const submitted = page.waitForRequest(CLIENT_ORIGIN + api);
  await inDialog("Turn on").click();
  expect((await submitted).postDataJSON()).toEqual({ destination, command });
  await expect(button(page, "Pause")).toBeVisible();
  const after = await readStatus(page, destination);
  expect(after.enabled).toBe(true);
  expect(after.revision).not.toBe(before.revision);
  expect(after.designation).toEqual(before.designation);

  // Nothing answers at the address, which the page finds out from the server's report.
  await expect
    .poll(async () => (await readStatus(page, destination)).health?.failure?.reason)
    .toBe("unreachable");
  await page.reload();
  await expect(main.getByRole("alert")).toContainText("Can't reach Renamed");
  await expect(main).toContainText("Waiting to be sentNot known yet");
  await button(page, "Check a person").click();
  await field(page, "Person").fill(person.username);
  await inDialog("Check").click();
  await expect(dialog.getByRole("listitem")).toContainText("The account is about to be created.");
  await inDialog("Close").click();

  await button(page, "Pause").click();
  await inDialog("Pause").click();
  await expect(button(page, "Resume")).toBeVisible();
  expect((await readStatus(page, destination)).paused).toBe(true);

  await page.goto(rulePath);
  await button(page, "Remove Alice").click();
  await expect(dialog).toContainText("This person no longer gets an account in Renamed.");
  await expect(dialog.getByRole("listitem")).toContainText("Alice");
  await inDialog("Remove").click();
  await expect(dialog).toHaveCount(0);
  await expect(main).toContainText("Nobody yet.");
  expect(Object.values((await readStatus(page, destination)).rules ?? {})).toMatchObject([
    { name: "Staff", sources: [] },
  ]);
});
