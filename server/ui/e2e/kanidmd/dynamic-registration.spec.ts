import { expect, test, uniqueName } from "./accounts.ts";
import { heading, signIn, unlock } from "./pages.ts";

// DCR_REHEARSAL=1 pnpm test:kanidmd dynamic-registration

test.skip(process.env["DCR_REHEARSAL"] !== "1", "Requires the draft registration schema");
test.use({ trace: "off" });

test("an OAuth2 administrator lets apps connect themselves, and turns it off again", async ({
  accounts,
  page,
}) => {
  const editor = await accounts.createWithPassword(uniqueName(), "Synthetic OAuth2 Administrator");
  await accounts.addToGroup(editor, "idm_oauth2_admins");
  const app = {
    name: uniqueName(),
    displayName: "Synthetic Registration Service",
    address: "https://service.example/callback",
  };
  await accounts.addApplication(app, editor, ["read"], "public");
  await signIn(page, editor);
  await page.getByRole("link", { name: "OAuth2 clients", exact: true }).click();
  await page.getByRole("link", { name: app.displayName, exact: true }).click();
  await expect(heading(page)).toHaveText(app.displayName);
  const tab = page.getByRole("tab", { name: "Connected apps" });
  await tab.click();
  const panel = page.getByRole("tabpanel", { name: "Connected apps" });
  const off = "Off. Nobody can connect an app this way.";
  await expect(panel.getByText(off, { exact: true })).toBeVisible();

  // The server requires reauthentication for writes and preserves the policy on denial.
  const result = await page.evaluate(async (path) => {
    function post(address: string, body: unknown) {
      return fetch(address, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
    }
    const change = await post(path, {
      enable: { allowed_profiles: ["interactive"], scopes: ["read"], eligible: [] },
    });
    const readback = await post(`${path}/_query`, "status");
    const { status } = await readback.json();
    return { change: change.status, readback: readback.status, disabled: status?.policy === null };
  }, `/v1/oauth2/${app.name}/_registration`);
  expect(result).toEqual({ change: 403, readback: 200, disabled: true });

  // The form opens once editing is unlocked.
  await panel.getByRole("button", { name: "Turn on" }).press("Enter");
  await unlock(page, editor);
  const dialog = page.getByRole("dialog", { name: "Let apps connect themselves?" });
  for (const scope of ["openid", "profile", "email"]) {
    await dialog.getByRole("checkbox", { name: scope }).uncheck();
  }
  await dialog.getByLabel("Other scopes", { exact: true }).fill("read");
  const short = dialog.getByRole("checkbox", { name: "For a short time" });
  await short.uncheck();
  const submit = dialog.getByRole("button", { name: "Turn on" });
  await submit.press("Enter");
  await expect(dialog.getByText("Choose at least one.")).toBeVisible();
  await expect(short).toBeFocused();
  await short.check();
  await submit.press("Enter");
  await expect(dialog).toHaveCount(0);
  const duration = panel.getByText("For a short time, then people approve again.", { exact: true });
  await expect(duration).toBeVisible();
  await expect(panel.getByText("read", { exact: true })).toBeVisible();
  await expect(panel).toContainText("Nobody can connect apps yet.");
  await expect(panel).toContainText("No connected apps.");

  // They can see themselves, but no other people or groups without more permissions.
  await panel.getByRole("button", { name: "Allow" }).first().press("Enter");
  const allow = page.getByRole("dialog", { name: "Allow a person or group" });
  await allow.getByRole("combobox", { name: "Name" }).fill(editor.username);
  await allow.getByRole("button", { name: "Allow" }).press("Enter");
  await expect(allow).toHaveCount(0);
  await expect(
    panel.getByRole("button", { name: "Remove Synthetic OAuth2 Administrator" }),
  ).toBeVisible();
  await expect(panel).not.toContainText("Nobody can connect apps yet.");

  // Somebody else changes the scopes while a form is open. The server refuses what it sends.
  await panel.getByRole("button", { name: "Change what apps can ask for" }).press("Enter");
  const scopes = page.getByRole("dialog", { name: "What apps can ask for" });
  await scopes.getByLabel("Other scopes", { exact: true }).fill("read, late");
  const other = await page.evaluate(async (path) => {
    const post = (address: string, body: unknown) =>
      fetch(address, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
    const { status } = await (await post(`${path}/_query`, "status")).json();
    const { generation, revision } = status.policy;
    const change = { set_scopes: { generation, revision, scopes: ["read", "other"] } };
    return { first: (await post(path, change)).status, again: (await post(path, change)).status };
  }, `/v1/oauth2/${app.name}/_registration`);
  expect(other).toEqual({ first: 200, again: 409 });
  await scopes.getByRole("button", { name: "Save" }).press("Enter");
  await expect(scopes.getByRole("alert")).toContainText("Close this and look at it again.");
  await expect(scopes.getByRole("button", { name: "Save" })).toHaveCount(0);
  await scopes.getByRole("button", { name: "Close" }).first().press("Enter");
  await expect(panel.getByText(/^(read, other|other, read)$/)).toBeVisible();

  await page.reload();
  await expect(duration).toBeVisible();
  await panel.getByRole("button", { name: "Turn off" }).press("Enter");
  const confirmation = page.getByRole("dialog", { name: "Turn this off?" });
  await confirmation.getByRole("button", { name: "Turn off" }).press("Enter");
  await expect(confirmation).toHaveCount(0);
  await expect(panel.getByText(off, { exact: true })).toBeVisible();
  await page.reload();
  await expect(panel.getByText(off, { exact: true })).toBeVisible();
});
