import { AxeBuilder } from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { ALICE, expect, json, returnToPage, test } from "./api.ts";

const destination = "22222222-0000-4000-8000-000000000001";
const revision = "22222222-0000-4000-8000-000000000002";
const generation = "22222222-0000-4000-8000-000000000003";
const replica = "22222222-0000-4000-8000-000000000004";
const next = "22222222-0000-4000-8000-000000000005";
const path = `/ui/scim-outbound/${destination}`;
const query = `/v1/scim_outbound/${destination}/_query`;
const active = {
  ...ALICE,
  privilege: { state: "active", expires_at: ALICE.expires_at },
};
const status = {
  destination,
  revision,
  enabled: true,
  paused: false,
  local_activation: "active",
  last_credential_test: null,
  configured: true,
  endpoint: "https://provider.example/scim/v2",
  policy: {
    username_format: "unrestricted",
    allowed_domains: [],
    email_mode: "contacts",
    one_per_person_per_domain: false,
  },
  designation: { replica, generation },
  loss_threshold: 0,
  outstanding: 2,
  pending_suspensions: 1,
  rules: {},
  access: {
    configure: true,
    enable: true,
    endpoint: false,
    group: false,
    routing: false,
    display: false,
    designate: false,
    credential: false,
    rules: false,
    assign: false,
    retry: false,
  },
  health: {
    seen_at: 1700000000,
    completed_at: 1700000000,
    held: 2,
    unresolved: 2,
    suspension_due_since: 1700000000,
    failure: null,
    recovery_required: true,
    drained: false,
  },
};
const review = {
  destination,
  revision,
  generation,
  evidence: "opaque-provider-inventory",
  unresolved: 2,
};
const reviewButton = (page: Page) => page.getByRole("button", { name: "Review writer recovery" });
const acceptButton = (page: Page) => page.getByRole("button", { name: "Accept writer recovery" });
const isolated = (page: Page) =>
  page.getByLabel("I verified that any previous writer is isolated from the provider.");
const accounted = (page: Page) => page.getByLabel(/I accounted for all work still in flight/);
const confirmed = (page: Page) => page.getByLabel(/I reviewed this recovery and accept/);

async function attest(page: Page) {
  await isolated(page).check();
  await accounted(page).check();
  await confirmed(page).check();
}

test.beforeEach(({ api }) => {
  api.session = json(active);
});

test("an empty recovery requires both attestations and accepts only the exact reviewed evidence by keyboard", async ({
  page,
}) => {
  const empty = { ...review, unresolved: 0 };
  let finished = false;
  let reviews = 0;
  await page.route(query, (route) =>
    json({ status: { ...status, health: { ...status.health, recovery_required: !finished } } })(
      route,
    ),
  );
  await page.route("/v1/scim_outbound", (route) => {
    const body = route.request().postDataJSON();
    if ("review_recovery" in body.command) {
      expect(body).toEqual({ destination, command: { review_recovery: { revision, generation } } });
      reviews++;
      return json({ recovery_review: empty })(route);
    }
    expect(body).toEqual({
      destination,
      command: {
        finish_recovery: {
          review: empty,
          previous_writer_isolated: true,
          inflight_work_accounted_for: true,
        },
      },
    });
    finished = true;
    return json("recovery_finished")(route);
  });
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto(path);
  await reviewButton(page).click();
  await expect(page.getByText(/Unresolved ownership entries · 0/)).toBeVisible();
  await expect(page.getByText(/An empty inventory cannot rule out a late create/)).toBeVisible();
  await expect(
    page.getByText(/Accepting recovery allows eligible Users with sufficient evidence/),
  ).toBeVisible();
  await expect(page.getByText(/Pending suspensions at the last status check · 1/)).toBeVisible();
  await expect(page.getByText(/Access removal may be overdue/)).toBeVisible();
  await expect(page.getByText(/opaque-provider-inventory/)).toHaveCount(0);
  await acceptButton(page).press("Enter");
  await expect(isolated(page)).toBeFocused();
  await isolated(page).press("Space");
  await acceptButton(page).press("Enter");
  await expect(accounted(page)).toBeFocused();
  expect(finished).toBe(false);
  await accounted(page).press("Space");
  await acceptButton(page).press("Enter");
  await expect(confirmed(page)).toBeFocused();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
  const result = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(result.violations).toEqual([]);
  await confirmed(page).press("Space");
  await acceptButton(page).press("Enter");
  await expect(page.getByText(/Kanidm accepted writer recovery/)).toBeVisible();
  await expect(acceptButton(page)).toHaveCount(0);
  await expect(page.getByText("Unresolved assignments", { exact: true })).toBeVisible();
  expect(reviews).toBe(1);
});

test("re-review and changed status discard attestations while identical observations preserve them", async ({
  page,
}) => {
  let current = revision;
  let currentGeneration = generation;
  let requests = 0;
  let unresolved = 2;
  let holdStatus = false;
  let releaseStatus = () => {};
  await page.route(query, async (route) => {
    if (holdStatus)
      await new Promise<void>((resolve) => {
        releaseStatus = resolve;
      });
    return json({
      status: {
        ...status,
        health: { ...status.health, unresolved },
        revision: current,
        designation: { replica, generation: currentGeneration },
      },
    })(route);
  });
  await page.route("/v1/scim_outbound", (route) => {
    requests++;
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: {
        review_recovery: { revision: current, generation: currentGeneration },
      },
    });
    return json({
      recovery_review: { ...review, revision: current, generation: currentGeneration },
    })(route);
  });
  await page.goto(path);
  await reviewButton(page).click();
  await attest(page);
  await reviewButton(page).click();
  await expect(isolated(page)).not.toBeChecked();
  await expect(accounted(page)).not.toBeChecked();
  await expect(confirmed(page)).not.toBeChecked();
  await attest(page);
  await accounted(page).focus();
  holdStatus = true;
  const observed = page.waitForResponse((response) => response.url().endsWith(query));
  await page.evaluate(returnToPage);
  await expect(reviewButton(page)).toHaveAttribute("aria-disabled", "true");
  await expect(acceptButton(page)).toHaveAttribute("aria-disabled", "true");
  await expect(accounted(page)).toBeFocused();
  // Exercise the handlers directly: aria-disabled must also prevent requests.
  await reviewButton(page).evaluate((button) => {
    if (!(button instanceof HTMLButtonElement)) throw new Error("Expected a button");
    button.click();
  });
  await acceptButton(page).evaluate((button) => button.closest("form")!.requestSubmit());
  expect(requests).toBe(2);
  await expect(accounted(page)).toBeFocused();
  holdStatus = false;
  releaseStatus();
  await observed;
  await expect(reviewButton(page)).toBeEnabled();
  expect(requests).toBe(2);
  await expect(accounted(page)).toBeFocused();
  await expect(isolated(page)).toBeChecked();
  await expect(accounted(page)).toBeChecked();
  await expect(confirmed(page)).toBeChecked();
  for (const change of [
    () => {
      current = next;
    },
    () => {
      currentGeneration = next;
    },
    () => {
      unresolved++;
    },
  ]) {
    await attest(page);
    change();
    await page.evaluate(returnToPage);
    await expect(acceptButton(page)).toHaveCount(0);
    await reviewButton(page).click();
    await expect(isolated(page)).not.toBeChecked();
    await expect(accounted(page)).not.toBeChecked();
    await expect(confirmed(page)).not.toBeChecked();
  }
  await attest(page);
  await page.getByRole("button", { name: "Refresh status" }).click();
  await expect(acceptButton(page)).toHaveCount(0);
  await reviewButton(page).click();
  await expect(isolated(page)).not.toBeChecked();
  await expect(accounted(page)).not.toBeChecked();
  expect(requests).toBe(6);
});

test("recovery stays read-only without effective configuration authority, elevation and a local recovery hold", async ({
  page,
  api,
}) => {
  for (const override of [
    { access: { ...status.access, configure: false } },
    { access: { ...status.access, enable: false } },
    { local_activation: "inactive" },
    { local_activation: "not_designated" },
    { local_activation: "unavailable" },
    { designation: null },
    { rules: null },
    { health: null },
    { health: { ...status.health, recovery_required: false } },
    { health: { ...status.health, drained: true } },
  ]) {
    await page.route(query, json({ status: { ...status, ...override } }));
    await page.goto(path);
    await expect(page.getByText("Pending suspensions", { exact: true })).toBeVisible();
    await expect(reviewButton(page)).toHaveCount(0);
    await expect(acceptButton(page)).toHaveCount(0);
  }
  api.session = json({ ...active, privilege: { state: "read_only" } });
  await page.route(query, json({ status }));
  await page.goto(path);
  await expect(page.getByText("Pending suspensions", { exact: true })).toBeVisible();
  await expect(reviewButton(page)).toHaveCount(0);
});

for (const code of [403, 409]) {
  test(`denied or stale recovery (${code}) keeps the hold and cannot replay`, async ({ page }) => {
    let finishes = 0;
    await page.route(query, json({ status }));
    await page.route("/v1/scim_outbound", (route) => {
      if ("review_recovery" in route.request().postDataJSON().command)
        return json({ recovery_review: review })(route);
      finishes++;
      return json("private-provider-error", code)(route);
    });
    await page.goto(path);
    await reviewButton(page).click();
    await attest(page);
    await acceptButton(page).click();
    await expect(
      page
        .getByRole("alert")
        .filter({ hasText: code === 403 ? "do not have permission" : "may have changed" }),
    ).toBeVisible();
    await expect(page.getByText("private-provider-error")).toHaveCount(0);
    await expect(page.getByText(/Kanidm accepted writer recovery/)).toHaveCount(0);
    await expect(acceptButton(page)).toHaveCount(0);
    await page.getByRole("button", { name: "Refresh status" }).click();
    await expect(acceptButton(page)).toHaveCount(0);
    await expect(page.getByText(/Recovery is required/)).toBeVisible();
    await reviewButton(page).click();
    await expect(isolated(page)).not.toBeChecked();
    await expect(accounted(page)).not.toBeChecked();
    expect(finishes).toBe(1);
  });
}

test("reauthentication and reconnect discard reviewed evidence without sending acceptance", async ({
  page,
  api,
}) => {
  let finishes = 0;
  await page.route(query, json({ status }));
  await page.route("/v1/scim_outbound", (route) => {
    if ("finish_recovery" in route.request().postDataJSON().command) finishes++;
    return json({ recovery_review: review })(route);
  });
  await page.goto(path);
  await reviewButton(page).click();
  await attest(page);
  api.session = json(ALICE);
  await page.evaluate(returnToPage);
  await expect(page.getByText("You must confirm your identity first")).toBeVisible();
  await expect(acceptButton(page)).toHaveCount(0);
  api.session = json(active);
  await page.evaluate(returnToPage);
  await reviewButton(page).click();
  await expect(isolated(page)).not.toBeChecked();
  await expect(accounted(page)).not.toBeChecked();
  await attest(page);
  await page.context().setOffline(true);
  await expect(acceptButton(page)).toHaveCount(0);
  await page.context().setOffline(false);
  await expect(acceptButton(page)).toHaveCount(0);
  await reviewButton(page).click();
  await expect(isolated(page)).not.toBeChecked();
  await expect(accounted(page)).not.toBeChecked();
  expect(finishes).toBe(0);
});

test("an expired session interrupts recovery acceptance without success", async ({ page, api }) => {
  await page.route(query, json({ status }));
  await page.route("/v1/scim_outbound", (route) => {
    if ("review_recovery" in route.request().postDataJSON().command)
      return json({ recovery_review: review })(route);
    api.session = json({ state: "expired" });
    return json("sessionexpired", 401)(route);
  });
  await page.goto(path);
  await reviewButton(page).click();
  await attest(page);
  await acceptButton(page).click();
  await expect(page.getByRole("heading", { name: "Your session has ended" })).toBeVisible();
  await expect(acceptButton(page)).toHaveCount(0);
  await expect(page.getByText(/Kanidm accepted writer recovery/)).toHaveCount(0);
});

for (const reply of [
  { recovery_review: null },
  "writer_unavailable",
  { writer_blocked: "busy" },
  { recovery_review: { ...review, destination: replica } },
]) {
  test(`recovery review ${JSON.stringify(reply)} never offers acceptance`, async ({ page }) => {
    await page.route(query, json({ status }));
    await page.route("/v1/scim_outbound", json(reply));
    await page.goto(path);
    await reviewButton(page).click();
    await expect(
      page.getByText(
        typeof reply === "object" && "recovery_review" in reply && reply.recovery_review === null
          ? /no longer requires recovery/
          : typeof reply === "string"
            ? /unavailable. Check/
            : "writer_blocked" in reply
              ? /writer is busy/
              : /response that this page/,
      ),
    ).toBeVisible();
    await expect(acceptButton(page)).toHaveCount(0);
  });
}

test("configuration authority retains Pause with hidden rules while withholding recovery and enablement", async ({
  page,
}) => {
  let paused = false;
  await page.route(query, (route) =>
    json({
      status: {
        ...status,
        access: { ...status.access, enable: false },
        rules: null,
        policy: null,
        paused,
        revision: paused ? next : revision,
      },
    })(route),
  );
  await page.route("/v1/scim_outbound", (route) => {
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { pause: { revision } },
    });
    paused = true;
    return json({ applied: { destination, revision: next } })(route);
  });
  await page.goto(path);
  await expect(page.getByRole("button", { name: "Pause provisioning" })).toBeVisible();
  await expect(reviewButton(page)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable provisioning" })).toHaveCount(0);
  await page.getByLabel(/Pause provisioning for/).check();
  await page.getByRole("button", { name: "Pause provisioning" }).press("Enter");
  await expect(page.getByText(/Kanidm saved revision/)).toContainText(next);
});

for (const enabled of [false, true]) {
  test(`repair-only saved rules with provisioning ${enabled ? "enabled" : "disabled"} retain stop authority without Enable or Recovery`, async ({
    page,
  }) => {
    let paused = false;
    await page.route(query, (route) =>
      json({
        status: {
          ...status,
          enabled,
          paused,
          revision: paused ? next : revision,
          access: { ...status.access, enable: false },
        },
      })(route),
    );
    await page.route("/v1/scim_outbound", (route) => {
      expect(route.request().postDataJSON()).toEqual({
        destination,
        command: { pause: { revision } },
      });
      paused = true;
      return json({ applied: { destination, revision: next } })(route);
    });
    await page.goto(path);
    await expect(page.getByText("Pending suspensions", { exact: true })).toBeVisible();
    await expect(reviewButton(page)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Enable provisioning" })).toHaveCount(0);
    const pause = page.getByRole("button", { name: "Pause provisioning" });
    if (enabled) {
      await expect(pause).toBeVisible();
      await page.getByLabel(/Pause provisioning for/).check();
      await pause.press("Enter");
      await expect(page.getByText(/Kanidm saved revision/)).toContainText(next);
    } else await expect(pause).toHaveCount(0);
  });
}

test("saved-rule review authority permits recovery while source evidence remains hidden", async ({
  page,
}) => {
  await page.route(query, (route) => {
    const body: unknown = route.request().postDataJSON();
    if (body === "status") return json({ status })(route);
    expect(body).toEqual({ explain: { person: next } });
    return json({ explanation: null })(route);
  });
  await page.route("/v1/scim_outbound", (route) => {
    expect(route.request().postDataJSON()).toEqual({
      destination,
      command: { review_recovery: { revision, generation } },
    });
    return json({ recovery_review: review })(route);
  });
  await page.goto(path);
  await page.getByLabel("Person UUID", { exact: true }).fill(next);
  await page.getByRole("button", { name: "Explain provisioning" }).click();
  await expect(
    page
      .getByRole("heading", { name: "Explain provisioning" })
      .locator("..")
      .locator('[aria-live="polite"]'),
  ).toContainText(/not enough visible/);
  await reviewButton(page).click();
  await expect(acceptButton(page)).toBeVisible();
  await expect(isolated(page)).not.toBeChecked();
  await expect(accounted(page)).not.toBeChecked();
});
