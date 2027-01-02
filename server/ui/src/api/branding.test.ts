import { expect, it, vi } from "vitest";
import { getSite } from "./site";

const REVISION = "a".repeat(64);
const PALETTE = { panel: "#052C36", lettering: "#FFF7E3", accent: "#F6CE80" };
const SITE = {
  display_name: "Example",
  has_image: true,
  signup_enabled: true,
  recovery_enabled: true,
  email_login_enabled: false,
};

async function siteWith(branding: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn<typeof fetch>(async () => Response.json({ ...SITE, branding })),
  );
  return getSite(new AbortController().signal);
}

it("has the defaults of a theme", async () => {
  const branding = { format: 1, revision: REVISION, palette: PALETTE, welcome: {} };
  expect(await siteWith(branding)).toEqual({
    ...SITE,
    branding: { ...branding, layout: "centred", surface: "plain" },
  });
});

it.each([
  ["another key", { css: "body {}" }],
  ["another key of the colours", { palette: { ...PALETTE, link: "#000000" } }],
  ["another key of the welcome card", { welcome: { heading: "Hello", link: "/" } }],
  ["a list as the welcome card", { welcome: [] }],
  ["a list as the colours", { palette: [] }],
  ["a text as the welcome card", { welcome: "Hello" }],
  ["nothing as the welcome card", { welcome: null }],
  ["colours that can't be read", { palette: { ...PALETTE, lettering: PALETTE.panel } }],
  ["a path as a picture", { logo: "../../v1/site/image" }],
  ["another format", { format: 2 }],
])("ignores all of a theme with %s, and nothing else", async (_, part) => {
  const answer = await siteWith({ format: 1, revision: REVISION, ...part });
  expect(answer).toEqual({ ...SITE, branding: null });
});

it("ignores a list in place of a theme", async () => {
  expect((await siteWith([])).branding).toBeNull();
});

it.each(["see example.com/login", "", 7, "a".repeat(65)])(
  "only ignores the greeting %j",
  async (heading) => {
    const { branding } = await siteWith({ format: 1, revision: REVISION, welcome: { heading } });
    expect(branding?.welcome).toEqual({});
  },
);
