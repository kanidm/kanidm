import { afterEach, expect, it, vi } from "vitest";
import { getSite } from "@/api/site";
import { STOCK_LOOK, logosOf, presentationOf } from "./look";

const SITE = {
  display_name: "Example",
  has_image: false,
  signup_enabled: true,
  recovery_enabled: true,
  email_login_enabled: false,
};
const REVISION = "0123456789abcdef".repeat(4);
const LOGO = "a".repeat(64);
const MARK = "b".repeat(64);
const PALETTE = { panel: "#052C36", lettering: "#FFF7E3", accent: "#F6CE80" };
const BRANDING = { revision: REVISION, format: 1, palette: PALETTE };

afterEach(() => vi.unstubAllGlobals());

async function load(site: object) {
  vi.stubGlobal("fetch", async () =>
    Response.json(site, { headers: { "X-KANIDM-OPID": "synthetic" } }),
  );
  return getSite(new AbortController().signal);
}

it("has the published choices and the addresses of the pictures", async () => {
  const site = await load({
    ...SITE,
    has_image: true,
    branding: {
      ...BRANDING,
      layout: "split",
      surface: "paper",
      welcome: {},
      logo: LOGO,
      sidebar_mark: MARK,
    },
  });
  const presentation = presentationOf(site);
  expect(presentation).toEqual({
    name: "Example",
    siteImage: "/v1/site/image",
    look: {
      palette: PALETTE,
      layout: "split",
      surface: "paper",
      welcome: { heading: null },
      images: {
        logo: `/v1/site/branding/${LOGO}`,
        sidebar_mark: `/v1/site/branding/${MARK}`,
      },
    },
  });
  expect(logosOf(presentation, "small", "packaged.svg").map(({ source }) => source)).toEqual([
    `/v1/site/branding/${MARK}`,
    `/v1/site/branding/${LOGO}`,
    "/v1/site/image",
    "packaged.svg",
  ]);
  expect(logosOf(presentation, "large", "packaged.svg").map(({ kind }) => kind)).toEqual([
    "branding",
    "site",
    "packaged",
  ]);
});

it.each([
  ["no branding", undefined],
  ["null", null],
  ["another format", { ...BRANDING, format: 2 }],
  ["no revision", { format: 1, palette: PALETTE }],
  ["colours that can't be read", { ...BRANDING, palette: { ...PALETTE, accent: "#0A3A46" } }],
  ["part of a palette", { ...BRANDING, palette: { panel: "#052C36" } }],
  ["a colour with more in it", { ...BRANDING, palette: { ...PALETTE, panel: "#052C36;x:y" } }],
  ["an unknown layout", { ...BRANDING, layout: "booklet" }],
  ["an unknown surface", { ...BRANDING, surface: "marble" }],
  ["an address in place of a digest", { ...BRANDING, logo: "https://example.com/logo.png" }],
  ["a digest in capitals", { ...BRANDING, logo: LOGO.toUpperCase() }],
  ["something else", "teal"],
])("looks like Kanidm with %s, and keeps the rest", async (_, branding) => {
  const site = await load({ ...SITE, branding });
  expect(site).toEqual({ ...SITE, branding: null });
  expect(presentationOf(site).look).toEqual(STOCK_LOOK);
});

it("greets people by name if the heading is not valid", async () => {
  const lookWith = async (welcome: object) =>
    presentationOf(await load({ ...SITE, branding: { ...BRANDING, welcome } })).look;
  expect((await lookWith({ heading: "Hello" })).welcome).toEqual({ heading: "Hello" });
  for (const heading of ["", "<b>Hello</b>", 1, null]) {
    expect(await lookWith({ heading })).toMatchObject({
      palette: PALETTE,
      welcome: { heading: null },
    });
  }
});

it("uses the name of Kanidm if the site has none", () => {
  expect(presentationOf(null)).toEqual({ name: null, siteImage: null, look: STOCK_LOOK });
  const site = { ...SITE, branding: null };
  expect(presentationOf({ ...site, display_name: "\u202E\u2069 " }).name).toBeNull();
  expect(presentationOf({ ...site, display_name: "<i>E\u202Ex</i>" }).name).toBe("<i>Ex</i>");
});
