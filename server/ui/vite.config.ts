import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { CommonServerOptions, Connect, Plugin } from "vite";
import { defineConfig } from "vitest/config";
import {
  CA_FILE,
  CERT_FILE,
  CLIENT_PORT,
  CONTENT_SECURITY_POLICY,
  KEY_FILE,
  MOCK_PORT,
  SERVER_ORIGIN,
} from "./dev/settings.ts";

/**
 * Serve the client from the origin that the development kanidmd is configured with, and pass API
 * requests on to it.
 *
 * Requests must reach kanidmd with the headers that the browser sent. Do not rewrite `Origin`,
 * `Sec-Fetch-Site` or cookies here, as that would bypass the request origin check.
 */
function kanidmdProxy(): CommonServerOptions {
  if (!existsSync(CERT_FILE)) {
    throw new Error('The development kanidmd is not running. Start it with "pnpm dev:server".');
  }
  const api = { target: SERVER_ORIGIN, ca: readFileSync(CA_FILE, "utf8") };
  return {
    port: CLIENT_PORT,
    https: { cert: readFileSync(CERT_FILE), key: readFileSync(KEY_FILE) },
    proxy: {
      "/v1/": api,
      "/scim/v1/": api,
      // Applications send the browser here.
      "/oauth2/authorise": api,
      // External providers return the browser here.
      "/oauth2/callback": api,
      // An OAuth2 client with ADFS compatibility shows the discovery address of this origin.
      "/adfs/": api,
      "/common/v2.0/": api,
    },
  };
}

/** Serve the client from `/ui` as well as `/ui/`, as kanidmd does. Vite only does the latter. */
function serveWithoutTrailingSlash(): Plugin {
  const rewrite: Connect.NextHandleFunction = (request, _, next) => {
    request.url = request.url?.replace(/^\/ui(?=$|\?)/, "/ui/");
    next();
  };
  return {
    name: "kanidm:serve-without-trailing-slash",
    configureServer: ({ middlewares }) => void middlewares.use(rewrite),
    configurePreviewServer: ({ middlewares }) => void middlewares.use(rewrite),
  };
}

export default defineConfig(({ command, mode }) => {
  const isServer = command === "serve" && mode !== "test";
  const server: CommonServerOptions = {
    host: "localhost",
    strictPort: true,
    // The client and API are only used from their own origin.
    cors: false,
    ...(isServer && (mode === "mock" ? { port: MOCK_PORT } : kanidmdProxy())),
  };

  return {
    base: "/ui/",
    plugins: [react(), tailwindcss(), serveWithoutTrailingSlash()],
    resolve: { alias: { "@": join(import.meta.dirname, "src") } },
    // The content security policy does not allow fonts from data: URLs.
    build: { assetsInlineLimit: 0, license: true },
    // Vite adds inline scripts and styles in development, so only the built client can be served
    // with the content security policy.
    server: {
      ...server,
      // Not the whole project, as that includes the password and database of the development kanidmd.
      fs: { allow: ["src", "node_modules"] },
    },
    preview: { ...server, headers: { "Content-Security-Policy": CONTENT_SECURITY_POLICY } },
    test: {
      include: ["src/**/*.test.ts"],
      unstubGlobals: true,
    },
  };
});
