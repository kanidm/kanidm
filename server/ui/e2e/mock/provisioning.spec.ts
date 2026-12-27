import { AxeBuilder } from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { ALICE, OPERATION_ID, PASSWORD, expect, json, returnToPage, test } from "./api.ts";

const destination = "11111111-0000-4000-8000-000000000001";
const revision = "11111111-0000-4000-8000-000000000002";
const next = "11111111-0000-4000-8000-000000000003";
const person = "11111111-0000-4000-8000-000000000004";
const group = "11111111-0000-4000-8000-000000000005";
const rule = "11111111-0000-4000-8000-000000000006";
const assignment = "11111111-0000-4000-8000-000000000007";
const path = `/ui/scim-outbound/${destination}`;
const query = `/v1/scim_outbound/${destination}/_query`;
const active = {
  ...ALICE,
  privilege: { state: "active", expires_at: ALICE.expires_at },
};
const config = {
  sources: [{ Person: person }, { Group: group }],
  primary: { LowercaseName: { suffix: "@example.org" } },
  display_name: true,
  retired: false,
};
const status = {
  destination,
  revision,
  enabled: false,
  paused: false,
  local_activation: "unavailable",
  last_credential_test: null,
  configured: true,
  endpoint: null,
  policy: {
    username_format: "email",
    allowed_domains: ["example.org"],
    email_mode: "managed_aliases",
    one_per_person_per_domain: true,
  },
  designation: null,
  loss_threshold: 0,
  pending_suspensions: 1,
  outstanding: 2,
  access: {
    configure: false,
    enable: false,
    endpoint: false,
    group: false,
    routing: false,
    display: false,
    designate: false,
    credential: false,
    rules: false,
    assign: true,
    retry: false,
  },
  rules: { [rule]: config },
};
const proposal = {
  revision,
  rules: { [rule]: { ...config, sources: [{ Group: group }] } },
  loss_threshold: null,
};
const review = {
  actor: ALICE.uuid,
  destination,
  proposal,
  losses: [{ person, rule, assignment }],
  previous_threshold: 0,
};

test.beforeEach(({ api }) => {
  api.session = json(active);
});

test("signing in returns to the destination and unlocking enables review without writing", async ({
  page,
  api,
}) => {
  api.session = json({ state: "anonymous" });
  api.login.methods = ["password"];
  api.login.unlockMethod = "password";
  let reads = 0;
  await page.route(query, (route) => {
    expect(route.request().postDataJSON()).toBe("status");
    reads++;
    return json({ status })(route);
  });
  await page.goto(path);
  const username = page.getByLabel("Username");
  await expect(username).toBeVisible();
  expect(reads).toBe(0);
  await username.fill("alice");
  await username.press("Enter");
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(path);
  await expect(page.getByText("Pending suspensions")).toBeVisible();
  const reviewButton = page.getByRole("button", { name: "Review changes" });
  await expect(reviewButton).toHaveCount(0);
  await page.getByRole("button", { name: "Unlock editing" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Password").fill(PASSWORD);
  await dialog.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(reviewButton).toBeEnabled();
  await expect(page).toHaveURL(path);
  await expect(page.getByLabel("Direct person UUIDs")).toHaveValue(person);
  expect(reads).toBeGreaterThanOrEqual(2);
});

async function openReview(page: Page) {
  await page.route(query, async (route) => {
    expect(route.request().method()).toBe("POST");
    const body: unknown = route.request().postDataJSON();
    if (body === "status") return json({ status })(route);
    expect(body).toEqual({ preview: proposal });
    return json({ impact: { review, confirmation_required: true } })(route);
  });
  await page.goto(path);
  await expect(page.getByText(/Independent membership edits bypass/)).toBeVisible();
  await expect(page.getByLabel("Login mapping")).toBeDisabled();
  await expect(page.getByLabel("Group UUIDs")).toHaveCount(0);
  await page.getByLabel("Direct person UUIDs").fill("");
  await page.getByRole("button", { name: "Review changes" }).press("Enter");
  await expect(page.getByText(new RegExp(assignment))).toBeVisible();
  await expect(page.getByLabel("Direct person UUIDs")).toBeDisabled();
}

test("delegate reviews the exact loss and confirms it by keyboard", async ({ page }) => {
  let writes = 0;
  await page.route("/v1/scim_outbound", async (route) => {
    writes++;
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { apply: { proposal, confirmation: review } },
    });
    await page.route(query, json({ status: { ...status, revision: next, rules: proposal.rules } }));
    return json({ applied: { destination, revision: next } })(route);
  });
  await openReview(page);
  const apply = page.getByRole("button", { name: "Apply changes" });
  await apply.press("Enter");
  const confirm = page.getByLabel("I confirm");
  await expect(confirm).toBeFocused();
  expect(writes).toBe(0);
  await confirm.press("Space");
  await apply.press("Enter");
  await expect(page.getByText(/Kanidm saved revision/)).toContainText(next);
  await expect(page.getByLabel("Direct person UUIDs")).toHaveValue("");
  expect(writes).toBe(1);
});

test("assignment edits preserve the saved rule name and forward reviewed additions", async ({
  page,
}) => {
  const addedPerson = "11111111-0000-4000-8000-000000000009";
  const namedRule = { ...config, name: "Mail access" };
  const changed = {
    ...namedRule,
    sources: [{ Person: person }, { Person: addedPerson }, { Group: group }],
  };
  const draft = { revision, rules: { [rule]: changed }, loss_threshold: null };
  const confirmation = {
    ...review,
    proposal: draft,
    losses: [],
    additions: [{ person: addedPerson, rule, assignment }],
  };
  await page.route(query, (route) => {
    const body: unknown = route.request().postDataJSON();
    if (body === "status")
      return json({ status: { ...status, rules: { [rule]: namedRule } } })(route);
    expect(body).toEqual({ preview: draft });
    return json({ impact: { review: confirmation, confirmation_required: false } })(route);
  });
  await page.route("/v1/scim_outbound", (route) => {
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { apply: { proposal: draft, confirmation } },
    });
    return json({ applied: { destination, revision: next } })(route);
  });
  await page.goto(path);
  await page.getByLabel("Direct person UUIDs").fill(`${person}\n${addedPerson}`);
  await page.getByRole("button", { name: "Review changes" }).click();
  await page.getByRole("button", { name: "Apply changes" }).click();
  await expect(page.getByText(/Kanidm saved revision/)).toContainText(next);
});

for (const code of [403, 409]) {
  test(`rejected write (${code}) cannot reuse the review or report success`, async ({ page }) => {
    let writes = 0;
    await page.route("/v1/scim_outbound", async (route) => {
      writes++;
      return json("synthetic-private-error", code)(route);
    });
    await openReview(page);
    await page.getByLabel("I confirm").check();
    await page.getByRole("button", { name: "Apply changes" }).click();
    const alert = page.getByRole("alert");
    await expect(alert).toContainText(code === 409 ? "may have changed" : "do not have permission");
    await expect(alert).toContainText(OPERATION_ID);
    await expect(alert).not.toContainText("synthetic-private-error");
    await expect(page.getByRole("button", { name: "Apply changes" })).toHaveCount(0);
    await expect(page.getByText(/Kanidm saved revision/)).toHaveCount(0);
    await page.getByRole("button", { name: "Refresh status" }).click();
    await expect(page.getByLabel("Direct person UUIDs")).toHaveValue(person);
    expect(writes).toBe(1);
  });
}

test("explanation distinguishes hidden, unknown and confirmed removal with no mutations", async ({
  page,
  api,
}) => {
  api.directory.administration.scim_outbound = { view: true, create: false };
  let hidden = true;
  await page.route(query, async (route) => {
    const body: unknown = route.request().postDataJSON();
    if (body === "status") return json({ status })(route);
    expect(body).toEqual({ explain: { person } });
    const row = {
      rule,
      assignment,
      eligibility: "Unknown",
      action: "Hold",
      paths: [],
      issues: ["IncompleteProvider", "MissingExtension"],
      primary_difference: null,
      observed_at: 1700000000,
      outstanding: true,
    };
    return json({
      explanation: hidden
        ? null
        : [
            row,
            {
              ...row,
              rule: next,
              assignment: revision,
              eligibility: "ConfirmedRemoval",
              action: "Suspend",
              issues: [],
            },
          ],
    })(route);
  });
  await page.goto("/ui/");
  await page.getByRole("link", { name: "Outbound SCIM" }).click();
  await page.getByLabel("Destination UUID").fill(destination);
  await page.getByRole("button", { name: "Open destination" }).press("Enter");
  await expect(page).toHaveURL(path);
  await page.getByLabel("Person UUID", { exact: true }).fill(person);
  const explain = page.getByRole("button", { name: "Explain provisioning" });
  const live = page
    .getByRole("heading", { name: "Explain provisioning" })
    .locator("..")
    .locator('[aria-live="polite"]');
  await expect(live).toBeEmpty();
  await live.evaluate((region) => region.setAttribute("data-existing-region", "true"));
  await explain.click();
  await expect(live).toContainText(/not enough visible/);
  await expect(live).toHaveAttribute("data-existing-region", "true");
  hidden = false;
  await explain.click();
  await expect(live.getByText("Eligibility is unknown.")).toBeVisible();
  await expect(live.getByText("Removal confirmed.")).toBeVisible();
  await expect(live).toHaveAttribute("data-existing-region", "true");
  await expect(page.getByText("Provider evidence is incomplete.")).toBeVisible();
  await expect(page.getByText("A required custom person field is missing.")).toBeVisible();
  await expect(page.getByText(/2023-11-14/)).toHaveCount(2);
  await expect(page.getByRole("button", { name: "Reconcile now" })).toHaveCount(0);
});

test("credential is submitted once to the bound destination and cleared on rejection", async ({
  page,
}) => {
  const token = "synthetic-only";
  await page.route(
    query,
    json({
      status: {
        ...status,
        endpoint: "https://example.org/scim",
        access: { ...status.access, credential: true },
      },
    }),
  );
  await page.route("/v1/scim_outbound", async (route) => {
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { set_credential: { revision, token } },
    });
    return json(token, 403)(route);
  });
  await page.goto(path);
  await expect(page.getByRole("button", { name: "Test credential" })).toBeDisabled();
  await page.getByLabel("New provider credential").fill(token);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await expect(page.getByRole("alert")).toContainText("do not have permission");
  await expect(page.getByRole("main")).not.toContainText(token);
  expect(
    await page.evaluate(() => JSON.stringify([localStorage, sessionStorage, location.href])),
  ).not.toContain(token);
});

test("a 401 replaces the review with the expired session page", async ({ page, api }) => {
  await openReview(page);
  api.session = json({ state: "expired" });
  await page.route("/v1/scim_outbound", json("sessionexpired", 401));
  await page.getByLabel("I confirm").check();
  await page.getByRole("button", { name: "Apply changes" }).click();
  await expect(page.getByRole("heading", { name: "Your session has ended" })).toBeVisible();
  await expect(page.getByRole("main")).not.toContainText(assignment);
});

test("loss of elevation discards a previously approved proposal", async ({ page, api }) => {
  await openReview(page);
  api.session = json(ALICE);
  await page.evaluate(returnToPage);
  await expect(page.getByText("You must confirm your identity first")).toBeVisible();
  await expect(page.getByRole("button", { name: "Apply changes" })).toHaveCount(0);
  await expect(page.getByRole("main")).not.toContainText(assignment);
  await expect(page.getByLabel("Direct person UUIDs")).toHaveCount(0);
});

for (const colorScheme of ["light", "dark"] as const) {
  test(`review accessibility at phone width in ${colorScheme} mode`, async ({ page }) => {
    await page.emulateMedia({ colorScheme });
    await page.setViewportSize({ width: 320, height: 640 });
    await openReview(page);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
    const results = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
      .analyze();
    expect(results.violations).toEqual([]);
  });
}

test("a read-only session sees counts without rule details or any mutation actions", async ({
  page,
  api,
}) => {
  api.session = json({ ...active, privilege: { state: "read_only" } });
  await page.route(
    query,
    json({
      status: { ...status, rules: null, policy: null, access: { ...status.access, assign: false } },
    }),
  );
  await page.goto(path);
  await expect(page.getByText("Pending suspensions")).toBeVisible();
  await expect(page.getByText(/not enough visible/)).toBeVisible();
  await expect(page.getByText("Address policy")).toHaveCount(0);
  await expect(page.getByText("Allowed domains")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Explain provisioning" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Review changes" })).toHaveCount(0);
  await expect(page.getByLabel("Login mapping")).toHaveCount(0);
  await expect(page.getByRole("main")).not.toContainText(group);
});

test("assignment and threshold changes share a single review with intact mappings", async ({
  page,
}) => {
  const mapping = {
    ...config,
    display_mapping: { Template: "{displayname}" },
    display_ownership: "InitialOnly",
    aliases: { [next]: { sources: null, value: { Fixed: "sample@example.org" }, required: true } },
  };
  const changed = { ...mapping, sources: [{ Group: group }] };
  const change = { revision, rules: { [rule]: changed }, loss_threshold: 10 };
  const impact = { review: { ...review, proposal: change }, confirmation_required: true };
  await page.route(query, async (route) => {
    const body: unknown = route.request().postDataJSON();
    if (body === "status")
      return json({
        status: {
          ...status,
          rules: { [rule]: mapping },
          access: { ...status.access, configure: true },
        },
      })(route);
    expect(body).toEqual({ preview: change });
    return json({ impact })(route);
  });
  await page.goto(path);
  await expect(page.getByText("Required alias · sample@example.org")).toBeVisible();
  await page.getByLabel("Direct person UUIDs").fill("");
  await page.getByLabel("Assignment loss threshold").fill("10");
  await page.getByRole("button", { name: "Review changes" }).click();
  await expect(page.getByText(/Previous threshold · 0/)).toBeVisible();
  await page.getByLabel("I confirm").check();
  await page.getByRole("button", { name: "Return to editing" }).press("Enter");
  await expect(page.getByRole("button", { name: "Review changes" })).toBeFocused();
  await expect(page.getByRole("button", { name: "Apply changes" })).toHaveCount(0);
});

const fullAccess = { ...status.access, rules: true, display: true, routing: true, group: true };
const aliasId = "11111111-0000-4000-8000-000000000008";
const mapping = {
  ...config,
  display_mapping: null,
  display_ownership: "Authoritative",
  aliases: {},
};
const alias = { required: false, sources: null, value: { Fixed: "sample@example.org" } };
const mapped = {
  ...status,
  access: fullAccess,
  rules: { [rule]: { ...mapping, aliases: { [aliasId]: alias } } },
};

for (const ownership of ["Authoritative", "InitialOnly", "ReportOnly"]) {
  test(`preview and apply ${ownership} display names, a group login template and a required alias`, async ({
    page,
  }) => {
    const loginTemplate =
      "{ext_firstname|remove_whitespace|lowercase}.{ext_lastname|remove_whitespace|lowercase}@example.org";
    const aliasTemplate =
      "{ext_firstname|remove_whitespace|lowercase}.{ext_lastname|lowercase}@other.example.org";
    const updated = {
      ...mapping,
      sources: [{ Group: group }],
      display_ownership: ownership,
      display_mapping: { Template: "{displayname} ({name})" },
      primary: { Template: loginTemplate },
      aliases: {
        [aliasId]: {
          required: true,
          sources: [{ Person: person }, { Group: group }],
          value: { Template: aliasTemplate },
        },
      },
    };
    const change = { ...proposal, rules: { [rule]: updated } };
    const confirmation = { ...review, proposal: change };
    const current = {
      ...mapped,
      policy: {
        ...mapped.policy,
        allowed_domains: ["example.org", "other.example.org"],
        one_per_person_per_domain: false,
      },
    };
    await page.route(query, async (route) => {
      const body: unknown = route.request().postDataJSON();
      if (body === "status") return json({ status: current })(route);
      expect(body).toEqual({ preview: change });
      return json({ impact: { review: confirmation, confirmation_required: true } })(route);
    });
    await page.route("/v1/scim_outbound", async (route) => {
      expect(route.request().postDataJSON()).toEqual({
        destination,
        command: { apply: { proposal: change, confirmation } },
      });
      await page.route(
        query,
        json({ status: { ...current, revision: next, rules: change.rules } }),
      );
      return json({ applied: { destination, revision: next } })(route);
    });
    await page.goto(path);
    await page.getByLabel("Direct person UUIDs").fill("");
    await page.getByLabel("Login mapping").selectOption("Template");
    await page.getByLabel("Login suffix").fill(updated.primary.Template);
    await page.getByLabel("Display name ownership").selectOption(ownership);
    await page.getByLabel("Display name mapping").selectOption("Template");
    await page.getByLabel("Display name suffix").fill(updated.display_mapping.Template);
    await page.getByLabel("Alias mapping method").selectOption("Template");
    await page.getByLabel("Alias suffix").fill(aliasTemplate);
    await page.getByLabel("Require this alias").check();
    await page.getByLabel("All assigned people").uncheck();
    await page.getByLabel("Alias person UUIDs").fill(person);
    await page.getByLabel("Alias group UUIDs").fill(group + "\n" + group);
    if (ownership === "ReportOnly") {
      await page.setViewportSize({ width: 320, height: 640 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
      const results = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
        .analyze();
      expect(results.violations).toEqual([]);
    }
    await page.getByRole("button", { name: "Review changes" }).click();
    await expect(page.getByText(/excludes changes to individual aliases/)).toBeVisible();
    await expect(page.getByLabel("Display name ownership")).toBeDisabled();
    await page.getByLabel("I confirm").check();
    await page.getByRole("button", { name: "Apply changes" }).click();
    await expect(page.getByText(/Kanidm saved revision/)).toBeVisible();
    await expect(page.getByLabel("Login suffix")).toHaveValue(loginTemplate);
    await expect(page.getByLabel("Display name ownership")).toHaveValue(ownership);
    await expect(page.getByLabel("Require this alias")).toBeChecked();
    await expect(page.getByLabel("Alias group UUIDs")).toHaveValue(group);
  });
}

test("new alias grants nobody until explicitly selected, keeps its ID, and supports removal", async ({
  page,
}) => {
  let key = "";
  let reviews = 0;
  await page.route(query, async (route) => {
    const body: unknown = route.request().postDataJSON();
    if (body === "status") return json({ status: mapped })(route);
    const sources = reviews === 0 ? [] : null;
    const change = {
      ...proposal,
      rules: {
        [rule]: {
          ...mapping,
          aliases: {
            [key]: { value: { Template: "{name}@example.org" }, required: false, sources },
          },
        },
      },
    };
    expect(body).toEqual({ preview: change });
    reviews++;
    return json({
      impact: { review: { ...review, proposal: change, losses: [] }, confirmation_required: false },
    })(route);
  });
  await page.goto(path);
  await page.getByLabel("Remove this mapping").check();
  await page.getByRole("button", { name: "Add alias mapping" }).click();
  const added = page.getByRole("group", { name: /^Alias mapping / }).last();
  key = (await added.locator("legend").first().innerText()).split(" ").at(-1) ?? "";
  expect(key).toMatch(/^[a-f0-9-]{36}$/);
  expect(key).not.toBe(aliasId);
  await added.getByLabel("Alias suffix").fill("{name}@example.org");
  await expect(added.getByLabel("All assigned people")).not.toBeChecked();
  await added.getByLabel("Alias group UUIDs").fill("invalid");
  const preview = page.getByRole("button", { name: "Review changes" });
  await preview.click();
  await expect(added.getByLabel("Alias group UUIDs")).toBeFocused();
  await added.getByLabel("Alias group UUIDs").fill("");
  await preview.click();
  const back = page.getByRole("button", { name: "Return to editing" });
  await back.click();
  await added.getByLabel("All assigned people").check();
  await preview.click();
  await expect(back).toBeVisible();
  await expect(page.getByLabel("I confirm")).toHaveCount(0);
  expect(reviews).toBe(2);
});

test("routing rights alone cannot edit an existing group selector or change display ownership", async ({
  page,
}) => {
  const restricted = {
    ...mapped,
    access: { ...fullAccess, display: false, group: false },
    rules: {
      [rule]: { ...mapping, aliases: { [aliasId]: { ...alias, sources: [{ Group: group }] } } },
    },
  };
  await page.route(query, json({ status: restricted }));
  await page.goto(path);
  await expect(page.getByLabel("Login mapping")).toBeEnabled();
  await expect(page.getByLabel("Display name ownership")).toBeDisabled();
  await expect(page.getByText(/Optional alias/)).toBeVisible();
  await expect(page.getByLabel("Remove this mapping")).toHaveCount(0);
});

test("email usernames with contact addresses have no managed alias controls", async ({ page }) => {
  await page.route(
    query,
    json({
      status: {
        ...mapped,
        policy: { ...mapped.policy, email_mode: "contacts" },
        rules: { [rule]: mapping },
      },
    }),
  );
  await page.goto(path);
  await expect(page.getByLabel("Display name ownership")).toBeEnabled();
  await expect(page.getByText("Email usernames · Contact addresses")).toBeVisible();
  await expect(page.getByText("example.org", { exact: true })).toBeVisible();
  await expect(page.getByText("One account", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Remove this mapping")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add alias mapping" })).toHaveCount(0);
});

test("an older managed-alias destination with an empty allowlist shows that no domains are allowed", async ({
  page,
}) => {
  await page.route(
    query,
    json({ status: { ...mapped, policy: { ...mapped.policy, allowed_domains: [] }, rules: {} } }),
  );
  await page.goto(path);
  await expect(page.getByText("Email usernames · Managed aliases")).toBeVisible();
  await expect(page.getByText("No domains allowed")).toBeVisible();
});

const designation = { generation: assignment, replica: next };
const writer = {
  ...status,
  enabled: true,
  local_replica: designation.replica,
  local_activation: "active",
  designation,
  endpoint: "https://example.org/scim",
  access: {
    ...status.access,
    configure: true,
    enable: true,
    credential: true,
    designate: true,
    retry: true,
  },
};

test("activation binds isolation confirmation to the committed generation and resets it on change", async ({
  page,
}) => {
  let writes = 0;
  let local_activation = "inactive";
  let generation = designation.generation;
  await page.route(query, (route) =>
    json({ status: { ...writer, local_activation, designation: { ...designation, generation } } })(
      route,
    ),
  );
  await page.route("/v1/scim_outbound", async (route) => {
    const activating = local_activation === "inactive";
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: activating
        ? { activate: { revision, generation, previous_writer_isolated: true } }
        : { deactivate: { revision, generation } },
    });
    local_activation = activating ? "active" : "inactive";
    writes++;
    return json(activating ? "activated" : "deactivated")(route);
  });
  await page.goto(path);
  await expect(page.getByText("Responding replica UUID")).toContainText(designation.replica);
  await expect(page.getByLabel("Writer replica UUID")).toHaveValue("");
  const activate = page.getByRole("button", { name: "Activate local writer", exact: true });
  const isolation = page.getByLabel(/I verified that any previous/);
  await expect(page.getByRole("button", { name: "Test credential" })).toBeDisabled();
  await page.setViewportSize({ width: 320, height: 640 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(results.violations).toEqual([]);
  await activate.press("Enter");
  await expect(isolation).toBeFocused();
  await isolation.check();
  generation = group;
  await page.evaluate(returnToPage);
  await expect(page.getByText(new RegExp("for generation " + group))).toBeVisible();
  await expect(isolation).not.toBeChecked();
  expect(writes).toBe(0);
  await isolation.check();
  await activate.press("Enter");
  await expect(page.getByText(/Kanidm activated the local/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Test credential" })).toBeEnabled();
  await page.getByLabel(/Deactivate replica/).check();
  await page.getByRole("button", { name: "Deactivate local writer" }).click();
  await expect(page.getByText(/Kanidm deactivated/)).toBeVisible();
  await expect(isolation).not.toBeChecked();
  expect(writes).toBe(2);
});

test("only the local designated replica offers activation with current authority", async ({
  page,
}) => {
  for (const overrides of [
    { local_activation: "inactive", designation: null },
    { local_activation: "inactive", access: { ...writer.access, designate: false } },
    { local_activation: "not_designated" },
    { local_activation: "unavailable" },
  ]) {
    await page.route(query, json({ status: { ...writer, ...overrides } }));
    await page.goto(path);
    await expect(page.getByRole("button", { name: "Test credential" })).toBeDisabled();
    await expect(page.getByRole("button", { name: /activate local writer/i })).toHaveCount(0);
    await expect(page.getByText(/I verified that any previous/)).toHaveCount(0);
  }
});

test("a stale activation cannot report success or carry confirmation to the next revision", async ({
  page,
}) => {
  await page.route(query, json({ status: { ...writer, local_activation: "inactive" } }));
  await page.route("/v1/scim_outbound", json("invalidstate", 409));
  await page.goto(path);
  const isolation = page.getByLabel(/I verified that any previous/);
  await isolation.check();
  await page.getByRole("button", { name: "Activate local writer" }).click();
  await expect(page.getByRole("alert")).toContainText(/may have changed/);
  await expect(page.getByText(/Kanidm activated the local/)).toHaveCount(0);
  await page.route(
    query,
    json({ status: { ...writer, local_activation: "inactive", revision: next } }),
  );
  await page.getByRole("button", { name: "Refresh status" }).click();
  await expect(isolation).not.toBeChecked();
});

test("pause and resume use new revisions without enabling disabled provisioning", async ({
  page,
}) => {
  let paused = false;
  let current = revision;
  await page.route(query, (route) =>
    json({ status: { ...writer, paused, revision: current } })(route),
  );
  await page.route("/v1/scim_outbound", async (route) => {
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: paused ? { resume: { revision: current } } : { pause: { revision: current } },
    });
    paused = !paused;
    current = paused ? next : group;
    return json({ applied: { destination, revision: current } })(route);
  });
  await page.goto(path);
  await page.getByLabel(/Pause provisioning for/).check();
  await page.getByRole("button", { name: "Pause provisioning" }).click();
  await expect(page.getByText("Paused", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Test credential" })).toBeDisabled();
  await page.getByLabel(/Resume provisioning for/).check();
  await page.getByRole("button", { name: "Resume provisioning" }).click();
  await expect(page.getByRole("button", { name: "Test credential" })).toBeEnabled();
  await page.route(query, json({ status: { ...writer, enabled: false, configured: false } }));
  await page.getByRole("button", { name: "Refresh status" }).click();
  await expect(page.getByText("Disabled", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("button", { name: /^(Resume|Pause|Enable) provisioning$/ }),
  ).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Test credential" })).toBeDisabled();
});

test("credential tests send no input and a completed probe time does not imply success", async ({
  page,
}) => {
  let tests = 0;
  await page.route(query, (route) =>
    json({ status: { ...writer, last_credential_test: tests ? 1700000000 : null } })(route),
  );
  await page.route("/v1/scim_outbound", async (route) => {
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { test_credential: { revision } },
    });
    tests++;
    return json(tests === 1 ? { writer_blocked: "credential_rejected" } : "credential_verified")(
      route,
    );
  });
  await page.goto(path);
  await page.getByLabel("New provider credential").fill("synthetic-unsaved");
  const probe = page.getByRole("button", { name: "Test credential" });
  await probe.click();
  await expect(page.getByRole("alert")).toContainText("provider rejected");
  await expect(page.getByText(/2023-11-14/)).toBeVisible();
  await expect(page.getByText(/provider accepted/)).toHaveCount(0);
  await probe.click();
  await expect(page.getByText(/provider accepted/)).toBeVisible();
  expect(tests).toBe(2);
});

test("manual reconciliation sends current person and rule only, displays blocks, and never replays", async ({
  page,
}) => {
  let writes = 0;
  await page.route(query, async (route) => {
    const body: unknown = route.request().postDataJSON();
    if (body === "status") return json({ status: writer })(route);
    expect(body).toEqual({ explain: { person } });
    return json({
      explanation: [
        {
          rule,
          assignment,
          eligibility: "Assigned",
          action: "Hold",
          paths: [{ Person: person }],
          issues: ["IncompleteProvider"],
          primary_difference: null,
          observed_at: null,
          outstanding: true,
        },
      ],
    })(route);
  });
  await page.route("/v1/scim_outbound", async (route) => {
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { retry: { revision, person, rule } },
    });
    return json(
      ["writer_unavailable", { writer_blocked: "busy" }, { writer_blocked: "held" }, "reconciled"][
        writes++
      ],
    )(route);
  });
  await page.goto(path);
  for (const message of [
    /unavailable. Check/,
    /writer is busy/,
    /held this assignment/,
    /completed reconciliation/,
  ]) {
    await page.getByLabel("Person UUID", { exact: true }).fill(person);
    await page.getByRole("button", { name: "Explain provisioning" }).click();
    await page.getByLabel(/Re-evaluate assignment/).check();
    await page.getByRole("button", { name: "Reconcile now" }).click();
    await expect(page.getByText(message)).toBeVisible();
    await expect(page.getByRole("button", { name: "Reconcile now" })).toHaveCount(0);
  }
  expect(writes).toBe(4);
});

const checkedAt = Date.parse("2026-01-01T12:00:00Z") / 1000;
const health = {
  seen_at: checkedAt - 10,
  completed_at: checkedAt - 20,
  held: 0,
  unresolved: 0,
  suspension_due_since: null,
  failure: null,
  recovery_required: false,
  drained: false,
};
const noWork = { ...writer, outstanding: 0, pending_suspensions: 0 };
const healthPanel = (page: Page) => page.getByRole("region", { name: "Writer health" });

test("missing and incomplete observations do not imply that the worker is idle", async ({
  page,
}) => {
  for (const value of [undefined, null, { ...health, seen_at: null, completed_at: null }]) {
    await page.route(query, json({ status: { ...noWork, health: value } }));
    await page.goto(path);
    const panel = healthPanel(page);
    await expect(panel).toContainText(
      value ? "running state is unknown" : "No worker health report",
    );
    await expect(panel).not.toContainText("idle");
  }
});

test("zero work is inconclusive and stale or future pass times show warnings", async ({ page }) => {
  await page.clock.setFixedTime(checkedAt * 1000);
  let seen_at = health.seen_at;
  await page.route(query, (route) =>
    json({ status: { ...noWork, health: { ...health, seen_at } } })(route),
  );
  await page.goto(path);
  const panel = healthPanel(page);
  await expect(panel).toContainText("idle writer");
  await expect(panel).toContainText("2026-01-01T11:59:40");
  for (const ahead of [1, 60]) {
    seen_at = checkedAt + ahead;
    await page.getByRole("button", { name: "Refresh status" }).click();
    await expect(panel).toContainText("idle writer");
    await expect(panel.getByRole("alert")).toHaveCount(0);
  }
  seen_at = checkedAt - 7200;
  await page.getByRole("button", { name: "Refresh status" }).click();
  await expect(panel.getByRole("alert")).toContainText("stopped worker");
  await expect(panel).not.toContainText("idle writer");
  seen_at = checkedAt + 3600;
  await page.getByRole("button", { name: "Refresh status" }).click();
  await expect(panel.getByRole("alert")).toContainText("ahead of this device");
  await expect(panel).not.toContainText("idle writer");
});

test("displays an unresolved suspension and quarantine without suggesting recovery or exposing provider errors", async ({
  page,
  api,
}) => {
  api.session = json({ ...active, privilege: { state: "read_only" } });
  await page.setViewportSize({ width: 320, height: 640 });
  await page.clock.setFixedTime(checkedAt * 1000);
  let nextCheck = checkedAt + 600;
  await page.route(query, (route) =>
    json({
      status: {
        ...writer,
        health: {
          ...health,
          held: 3,
          unresolved: 2,
          suspension_due_since: checkedAt - 3600,
          failure: {
            reason: "credential_rejected",
            since: checkedAt - 7200,
            quarantined_until: nextCheck,
            raw: "synthetic-private-response",
          },
          recovery_required: true,
          drained: true,
        },
      },
    })(route),
  );
  await page.goto(path);
  const panel = healthPanel(page);
  await expect(panel).toContainText("2026-01-01T11:00:00");
  await expect(panel).toContainText("removal may be overdue");
  await expect(panel).toContainText("provider rejected the credential");
  await expect(panel).toContainText("2026-01-01T10:00:00");
  await expect(panel).toContainText("2026-01-01T12:10:00");
  await expect(panel).toContainText("reported quarantine");
  await expect(panel).toContainText("Recovery is required");
  await expect(panel).toContainText("previous writer");
  await expect(panel).toContainText("generation stopped for handover");
  await expect(panel).not.toContainText("synthetic-private-response");
  await expect(
    panel
      .getByRole("term")
      .filter({ hasText: /^Held assignments$/ })
      .locator("+ dd"),
  ).toHaveText("3");
  await expect(
    panel
      .getByRole("term")
      .filter({ hasText: /^Unresolved assignments$/ })
      .locator("+ dd"),
  ).toHaveText("2");
  await expect(panel.getByRole("button")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /force|recover/i })).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(results.violations).toEqual([]);
  nextCheck = checkedAt - 600;
  await page.getByRole("button", { name: "Refresh status" }).click();
  await expect(panel).toContainText("Recovery remains unconfirmed");
  await expect(panel).toContainText("2026-01-01T10:00:00");
});

test("the writer explains when provider address evidence is incomplete", async ({ page }) => {
  await page.route(
    query,
    json({
      status: {
        ...writer,
        health: {
          ...health,
          failure: {
            reason: "incomplete_addresses",
            since: checkedAt,
            quarantined_until: null,
          },
        },
      },
    }),
  );
  await page.goto(path);
  await expect(healthPanel(page).getByRole("alert")).toContainText(
    "The provider returned incomplete email address data. The writer could not verify address ownership.",
  );
});

test("a planned drain requires separate confirmation and never queues behind a pass", async ({
  page,
}) => {
  let attempts = 0;
  let drained = false;
  await page.route(query, (route) =>
    json({
      status: {
        ...writer,
        local_activation: drained ? "inactive" : "active",
        health: { ...health, drained },
      },
    })(route),
  );
  await page.route("/v1/scim_outbound", (route) => {
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { drain: { revision, generation: designation.generation } },
    });
    drained = ++attempts === 2;
    return json(drained ? "drained" : { writer_blocked: "busy" })(route);
  });
  await page.goto(path);
  const drain = page.getByRole("button", { name: "Drain writer for handover" });
  const confirmation = page.getByLabel(
    new RegExp("Permanently stop generation " + designation.generation),
  );
  await page.getByLabel(/Deactivate replica/).check();
  await drain.press("Enter");
  await expect(confirmation).toBeFocused();
  expect(attempts).toBe(0);
  await confirmation.press("Space");
  await drain.press("Enter");
  await expect(
    page.getByRole("alert").filter({ hasText: "No manual request was queued" }),
  ).toBeVisible();
  await expect(confirmation).not.toBeChecked();
  await confirmation.check();
  await drain.press("Enter");
  await expect(page.getByText(/Kanidm drained this writer generation/)).toBeVisible();
  await expect(healthPanel(page)).toContainText("Handover drain recorded");
  await expect(drain).toHaveCount(0);
  await expect(page.getByRole("button", { name: /activate local writer/i })).toHaveCount(0);
  expect(attempts).toBe(2);
});

test("only an active designated writer with handover evidence offers a drain", async ({ page }) => {
  for (const overrides of [
    { health: null },
    { health: { ...health, recovery_required: true } },
    { health: { ...health, drained: true } },
    { access: { ...writer.access, designate: false } },
    { local_activation: "inactive" },
    { local_activation: "not_designated" },
    { local_activation: "unavailable" },
  ]) {
    await page.route(query, json({ status: { ...writer, health, ...overrides } }));
    await page.goto(path);
    await expect(healthPanel(page)).toBeVisible();
    await expect(page.getByRole("button", { name: "Drain writer for handover" })).toHaveCount(0);
  }
});

const disabled = {
  ...writer,
  enabled: false,
  access: { ...status.access, configure: true, enable: true, assign: false },
};
const enableButton = (page: Page) => page.getByRole("button", { name: "Enable provisioning" });
const enableConfirmation = (page: Page) =>
  page.getByLabel(/I approve provisioning with the saved rules/);

test("enablement uses only the confirmed saved revision and active generation", async ({
  page,
}) => {
  let writes = 0;
  let current = revision;
  let pending = 1;
  let generation = designation.generation;
  await page.route(query, (route) =>
    json({
      status: {
        ...disabled,
        enabled: writes > 0,
        pending_suspensions: pending,
        revision: current,
        designation: { ...designation, generation },
      },
    })(route),
  );
  await page.route("/v1/scim_outbound", (route) => {
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { enable: { revision: current, generation } },
    });
    writes++;
    current = aliasId;
    return json({ applied: { destination, revision: current } })(route);
  });
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto(path);
  const enable = enableButton(page);
  const confirm = enableConfirmation(page);
  await expect(page.getByText(/may immediately create/)).toContainText(writer.endpoint);
  await expect(page.getByText(/Saved rules ·/)).toContainText("1 active · 0 retired");
  await expect(page.getByText(/checks group membership/)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(results.violations).toEqual([]);
  await enable.press("Enter");
  await expect(confirm).toBeFocused();
  await confirm.press("Space");
  current = next;
  await page.evaluate(returnToPage);
  await expect(confirm).toHaveAccessibleName(new RegExp(current));
  await expect(confirm).not.toBeChecked();
  await confirm.check();
  generation = group;
  await page.evaluate(returnToPage);
  await expect(page.getByText(/may immediately create/)).toContainText(group);
  await expect(confirm).not.toBeChecked();
  await confirm.check();
  pending++;
  await page.evaluate(returnToPage);
  await expect(confirm).toHaveAccessibleName(/Pending suspensions · 2/);
  await expect(confirm).not.toBeChecked();
  expect(writes).toBe(0);
  await confirm.press("Space");
  await enable.press("Enter");
  await expect(page.getByText(/Kanidm saved revision/)).toContainText(aliasId);
  await expect(page.getByText("Enabled", { exact: true })).toBeVisible();
  await expect(enable).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Pause provisioning" })).toBeVisible();
  expect(writes).toBe(1);
});

test("saved rules after a confirmed removal allow enablement without live source edits", async ({
  page,
}) => {
  let enabled = false;
  await page.route(query, (route) => {
    const body: unknown = route.request().postDataJSON();
    if (body === "status")
      return json({ status: { ...disabled, enabled, revision: enabled ? next : revision } })(route);
    expect(body).toEqual({ explain: { person } });
    return json({ explanation: null })(route);
  });
  await page.route("/v1/scim_outbound", (route) => {
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { enable: { revision, generation: designation.generation } },
    });
    enabled = true;
    return json({ applied: { destination, revision: next } })(route);
  });
  await page.goto(path);
  await expect(page.getByText(/Saved rules ·/)).toContainText("1 active · 0 retired");
  await expect(page.getByText(`Rule ${rule}`, { exact: true })).toBeVisible();
  await expect(page.getByText(`Direct person UUIDs, one per line · ${person}`)).toBeVisible();
  await expect(page.getByText(`Group UUIDs, one per line · ${group}`)).toBeVisible();
  await expect(page.getByLabel("Direct person UUIDs")).toHaveCount(0);
  await expect(page.getByLabel("Login mapping")).toBeDisabled();
  const suffix = page.getByLabel("Login suffix, fixed value or template");
  await expect(suffix).toHaveValue("@example.org");
  await expect(suffix).toBeDisabled();
  await expect(page.getByLabel("Display name mapping")).toBeDisabled();
  await expect(page.getByLabel("Assignment loss threshold")).toBeEditable();
  await page.getByLabel("Person UUID", { exact: true }).fill(person);
  await page.getByRole("button", { name: "Explain provisioning" }).click();
  await expect(
    page
      .getByRole("heading", { name: "Explain provisioning" })
      .locator("..")
      .locator('[aria-live="polite"]'),
  ).toContainText(/not enough visible/);
  await expect(page.getByRole("button", { name: "Add a rule" })).toHaveCount(0);
  await expect(enableConfirmation(page)).toHaveAccessibleName(/Pending suspensions · 1/);
  await enableConfirmation(page).check();
  await enableButton(page).click();
  await expect(page.getByRole("button", { name: "Pause provisioning" })).toBeVisible();
});

test("enablement needs visible saved settings, configuration rights and a ready local writer", async ({
  page,
}) => {
  for (const overrides of [
    { access: { ...writer.access, configure: false } },
    { access: { ...writer.access, enable: false } },
    { enabled: true },
    { configured: false },
    { endpoint: null },
    { rules: null },
    { designation: null },
    { local_activation: "inactive" },
    { local_activation: "not_designated" },
    { local_activation: "unavailable" },
    { health: { ...health, drained: true } },
  ]) {
    await page.route(query, json({ status: { ...disabled, ...overrides } }));
    await page.goto(path);
    await expect(page.getByText("Pending suspensions", { exact: true })).toBeVisible();
    await expect(enableButton(page)).toHaveCount(0);
    await expect(enableConfirmation(page)).toHaveCount(0);
  }
});

for (const code of [403, 409]) {
  test(`rejected enablement (${code}) leaves provisioning disabled and requires a new review`, async ({
    page,
  }) => {
    let writes = 0;
    await page.route(
      query,
      json({ status: { ...disabled, rules: { [rule]: { ...config, retired: true } } } }),
    );
    await page.route("/v1/scim_outbound", (route) => {
      writes++;
      return json("private-error", code)(route);
    });
    await page.goto(path);
    await expect(page.getByText(/Saved rules ·/)).toContainText("0 active · 1 retired");
    await enableConfirmation(page).check();
    await enableButton(page).click();
    const alert = page.getByRole("alert");
    await expect(alert).toContainText(code === 403 ? "do not have permission" : "may have changed");
    await expect(alert).not.toContainText("private-error");
    await expect(enableButton(page)).toHaveCount(0);
    await expect(page.getByText(/Kanidm saved revision/)).toHaveCount(0);
    await page.getByRole("button", { name: "Refresh status" }).click();
    await expect(enableConfirmation(page)).not.toBeChecked();
    await expect(page.getByText("Disabled", { exact: true })).toBeVisible();
    expect(writes).toBe(1);
  });
}

test("an expired session interrupts enablement without reporting success", async ({
  page,
  api,
}) => {
  await page.route(query, json({ status: disabled }));
  await page.route("/v1/scim_outbound", json("sessionexpired", 401));
  await page.goto(path);
  await enableConfirmation(page).check();
  api.session = json({ state: "expired" });
  await enableButton(page).click();
  await expect(page.getByRole("heading", { name: "Your session has ended" })).toBeVisible();
  await expect(enableButton(page)).toHaveCount(0);
  await expect(page.getByText(/Kanidm saved revision/)).toHaveCount(0);
});

test("loss of elevation discards enablement confirmation", async ({ page, api }) => {
  await page.route(query, json({ status: disabled }));
  await page.goto(path);
  await enableConfirmation(page).check();
  api.session = json(ALICE);
  await page.evaluate(returnToPage);
  await expect(page.getByText("You must confirm your identity first")).toBeVisible();
  await expect(enableButton(page)).toHaveCount(0);
  api.session = json(active);
  await page.evaluate(returnToPage);
  await expect(enableConfirmation(page)).not.toBeChecked();
});

for (const inflight of [false, true]) {
  test(`write failure survives a changed revision ${inflight ? "before" : "after"} its response`, async ({
    page,
  }) => {
    await page.clock.install({ time: checkedAt * 1000 });
    let current = revision;
    let release = () => {};
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    await page.route(query, (route) =>
      json({ status: { ...writer, health, revision: current } })(route),
    );
    await page.route("/v1/scim_outbound", async (route) => {
      if (inflight) await held;
      return json("synthetic-private-error", 500)(route);
    });
    await page.goto(path);
    await page.getByLabel(/Pause provisioning for/).check();
    const request = page.waitForRequest("**/v1/scim_outbound");
    await page.getByRole("button", { name: "Pause provisioning" }).click();
    await request;
    const failure = page.getByRole("alert").filter({ hasText: "could not confirm the change" });
    if (!inflight) await expect(failure).toBeVisible();
    current = next;
    await page.evaluate(returnToPage);
    await expect(
      page
        .getByRole("term")
        .filter({ hasText: /^Revision$/ })
        .locator("+ dd"),
    ).toHaveText(next);
    release();
    await expect(failure).toContainText(OPERATION_ID);
    await expect(failure).not.toContainText("synthetic-private-error");
    await expect(failure.locator("..")).toBeFocused();
    current = assignment;
    await page.clock.fastForward(60_000);
    await expect(
      page
        .getByRole("term")
        .filter({ hasText: /^Revision$/ })
        .locator("+ dd"),
    ).toHaveText(assignment);
    await expect(failure).toContainText(OPERATION_ID);
    await expect(page.getByRole("button", { name: "Pause provisioning" })).toHaveCount(0);
    await page.getByRole("button", { name: "Refresh status" }).click();
    await expect(failure).toHaveCount(0);
  });
}

test("a confirmed offline write fails immediately and is never sent on reconnect", async ({
  page,
}) => {
  let writes = 0;
  let reads = 0;
  await page.route(query, (route) => {
    reads++;
    return json({ status: writer })(route);
  });
  await page.route("/v1/scim_outbound", async (route) => {
    writes++;
    await route.abort("internetdisconnected");
  });
  await page.goto(path);
  await page.getByLabel(/Pause provisioning for/).check();
  await page.context().setOffline(true);
  await page.getByRole("button", { name: "Pause provisioning" }).click();
  await expect(page.getByRole("alert")).toContainText("could not confirm the change");
  expect(writes).toBe(1);
  const priorReads = reads;
  await page.context().setOffline(false);
  await expect.poll(() => page.evaluate(() => navigator.onLine)).toBe(true);
  await page.evaluate(returnToPage);
  await expect.poll(() => reads).toBeGreaterThan(priorReads);
  await expect(page.getByRole("alert")).toContainText("could not confirm the change");
  expect(writes).toBe(1);
});
