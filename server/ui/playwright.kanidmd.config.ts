import { defineConfig, devices } from "@playwright/test";
import { SERVER_ORIGIN } from "./dev/settings.ts";

/**
 * Tests of the built client as a disposable kanidmd serves it. Use `pnpm test:kanidmd`, which also
 * tells kanidmd to use its own address as its origin.
 */
export default defineConfig({
  testDir: "e2e/kanidmd",
  fullyParallel: true,
  forbidOnly: !!process.env["CI"],
  use: {
    ...devices["Desktop Chrome"],
    baseURL: SERVER_ORIGIN,
    // The certificate is self-signed.
    ignoreHTTPSErrors: true,
    trace: "retain-on-failure",
  },
  webServer: {
    command: "pnpm run dev:server",
    wait: { stdout: /^Ready/m },
    // This includes building kanidmd.
    timeout: 30 * 60_000,
    gracefulShutdown: { signal: "SIGTERM", timeout: 10_000 },
  },
});
