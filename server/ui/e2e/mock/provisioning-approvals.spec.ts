import { AxeBuilder } from "@axe-core/playwright";
import { ALICE, expect, json, test } from "./api.ts";

const destination = "21111111-0000-4000-8000-000000000001";
const revision = "21111111-0000-4000-8000-000000000002";
const next = "21111111-0000-4000-8000-000000000003";
const person = "21111111-0000-4000-8000-000000000004";
const rule = "21111111-0000-4000-8000-000000000006";
const path = `/ui/scim-outbound/${destination}`;
const query = `/v1/scim_outbound/${destination}/_query`;
const config = {
  sources: [{ Person: person }],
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
  pending_suspensions: 0,
  outstanding: 0,
  access: {
    configure: false,
    enable: false,
    endpoint: false,
    group: true,
    routing: true,
    display: true,
    designate: false,
    credential: false,
    rules: true,
    assign: true,
    retry: false,
  },
  rules: { [rule]: config },
};

test.beforeEach(({ api }) => {
  api.session = json({
    ...ALICE,
    privilege: { state: "active", expires_at: ALICE.expires_at },
  });
});

test("explicit saved-rule reapproval keeps source fields and account identity", async ({
  page,
}) => {
  let writes = 0;
  await page.route(query, json({ status }));
  await page.route("/v1/scim_outbound", async (route) => {
    writes++;
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { reapprove: { revision, rule } },
    });
    await page.route(query, json({ status: { ...status, revision: next } }));
    return json({ applied: { destination, revision: next } })(route);
  });
  await page.goto(path);
  const approve = page.getByRole("button", { name: `Reapprove saved rule ${rule}`, exact: true });
  await approve.press("Enter");
  expect(writes).toBe(0);
  const confirmation = page.getByLabel(
    `I approve all saved sources and mappings for rule ${rule}`,
    { exact: false },
  );
  await expect(confirmation).toBeFocused();
  await confirmation.press("Space");
  await approve.press("Enter");
  await expect(page.getByText(/Kanidm saved revision/)).toContainText(next);
  await expect(page.getByLabel("Direct person UUIDs")).toHaveValue(person);
  expect(writes).toBe(1);
  await page.setViewportSize({ width: 320, height: 640 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
  const accessibility = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21aa"])
    .analyze();
  expect(accessibility.violations).toEqual([]);
});

for (const code of [403, 409]) {
  test(`reapproval reports denied or stale authority (${code})`, async ({ page }) => {
    let writes = 0;
    await page.route(query, json({ status }));
    await page.route("/v1/scim_outbound", (route) => {
      writes++;
      return route.fulfill({
        status: code,
        contentType: "application/json",
        body: JSON.stringify("accessdenied"),
      });
    });
    await page.goto(path);
    await page
      .getByLabel(`I approve all saved sources and mappings for rule ${rule}`, { exact: false })
      .check();
    await page.getByRole("button", { name: `Reapprove saved rule ${rule}`, exact: true }).click();
    await expect(page.getByRole("alert")).toBeVisible();
    expect(writes).toBe(1);
    await expect(page.getByText(/Kanidm saved revision/)).toHaveCount(0);
  });
}

test("repair-capable status allows removal of a saved deleted source through review", async ({
  page,
}) => {
  const proposal = {
    revision,
    rules: {
      [rule]: { ...config, sources: [], display_mapping: null, display_ownership: "Authoritative" },
    },
    loss_threshold: null,
  };
  const review = { actor: ALICE.uuid, destination, proposal, losses: [], previous_threshold: 0 };
  let writes = 0;
  await page.route(query, (route) => {
    const body: unknown = route.request().postDataJSON();
    if (body === "status") return json({ status })(route);
    expect(body).toEqual({ preview: proposal });
    return json({ impact: { review, confirmation_required: false } })(route);
  });
  await page.route("/v1/scim_outbound", async (route) => {
    writes++;
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { apply: { proposal, confirmation: review } },
    });
    await page.route(query, json({ status: { ...status, revision: next, rules: proposal.rules } }));
    return json({ applied: { destination, revision: next } })(route);
  });
  await page.goto(path);
  await page.getByLabel("Direct person UUIDs").fill("");
  await page.getByRole("button", { name: "Review changes" }).press("Enter");
  await page.getByRole("button", { name: "Apply changes" }).press("Enter");
  await expect(page.getByText(/Kanidm saved revision/)).toContainText(next);
  await expect(page.getByLabel("Direct person UUIDs")).toHaveValue("");
  expect(writes).toBe(1);
});

test("reapproval is absent with missing mapping authority", async ({ page }) => {
  await page.route(
    query,
    json({ status: { ...status, access: { ...status.access, display: false } } }),
  );
  await page.goto(path);
  await expect(page.getByLabel("Login mapping")).toBeVisible();
  await expect(page.getByRole("button", { name: /Reapprove saved rule/ })).toHaveCount(0);
});

test("retired rules offer selector cleanup while keeping mappings and retirement", async ({
  page,
}) => {
  const retired = { ...config, retired: true };
  const current = { ...status, rules: { [rule]: retired } };
  const proposal = {
    revision,
    rules: { [rule]: { ...retired, sources: [], aliases: {} } },
    loss_threshold: null,
  };
  const review = { actor: ALICE.uuid, destination, proposal, losses: [], previous_threshold: 0 };
  await page.route(query, (route) => {
    const body: unknown = route.request().postDataJSON();
    if (body === "status") return json({ status: current })(route);
    expect(body).toEqual({ preview: proposal });
    return json({ impact: { review, confirmation_required: false } })(route);
  });
  await page.route("/v1/scim_outbound", async (route) => {
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { apply: { proposal, confirmation: review } },
    });
    await page.route(
      query,
      json({ status: { ...current, revision: next, rules: proposal.rules } }),
    );
    return json({ applied: { destination, revision: next } })(route);
  });
  await page.goto(path);
  await expect(page.getByLabel("Login mapping")).toBeVisible();
  await expect(page.getByRole("button", { name: /Reapprove saved rule/ })).toHaveCount(0);
  await expect(page.getByLabel("Login mapping")).toBeDisabled();
  await page
    .getByLabel(`Remove saved source selectors from retired rule ${rule}`, { exact: false })
    .check();
  await page.getByRole("button", { name: "Review changes" }).click();
  await page.getByRole("button", { name: "Apply changes" }).click();
  await expect(page.getByText(/Kanidm saved revision/)).toContainText(next);
  await expect(page.getByText("Retired", { exact: true })).toBeVisible();
  await expect(
    page.getByLabel(`Remove saved source selectors from retired rule ${rule}`, { exact: false }),
  ).toHaveCount(0);
});
