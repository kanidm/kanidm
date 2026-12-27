/**
 * Build the client into the directory that kanidmd serves it from, in place of an earlier one, with
 * every notice that must accompany it. See "Fonts and licences" in the README.
 */

import { cp, readFile } from "node:fs/promises";
import { join } from "node:path";
import { build } from "vite";

const CLIENT = join(import.meta.dirname, "..");
const OUTPUT = join(CLIENT, "..", "core", "static", "web-client");
/** Not in `.vite`, because packaging can leave out hidden directories. */
const LICENCES = "licenses";
/** Vite writes the notices of the bundled packages here. */
const PACKAGES = join(LICENCES, "packages.md");

/** The notices of what Vite does not see as a bundled package. */
const OTHERS = {
  "shadcn-ui.txt": "src/components/ui/LICENSE",
  "logo.md": "src/assets/README.md",
  "tailwindcss.txt": "node_modules/tailwindcss/LICENSE",
  "tw-animate-css.txt": "node_modules/tw-animate-css/LICENSE",
};

await build({
  root: CLIENT,
  build: {
    outDir: OUTPUT,
    // It is outside of the project, so Vite does not do this by itself.
    emptyOutDir: true,
    license: { fileName: PACKAGES },
  },
});

const notices = await Promise.all([
  readFile(join(OUTPUT, PACKAGES), "utf8"),
  ...Object.values(OTHERS).map((path) => readFile(join(CLIENT, path), "utf8")),
]);
if (notices.some((notice) => !notice.trim())) {
  throw new Error("A notice that must accompany the client is empty");
}
for (const [name, path] of Object.entries(OTHERS)) {
  await cp(join(CLIENT, path), join(OUTPUT, LICENCES, name));
}
