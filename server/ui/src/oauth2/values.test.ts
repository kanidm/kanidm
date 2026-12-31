import { describe, expect, it } from "vitest";
import {
  addressProblem,
  isClaim,
  isInsecure,
  isScope,
  isWebAddress,
  listOf,
  hasOtherForm,
  isHomeResource,
  resourceProblem,
  valuesIn,
} from "./values";

describe("valuesIn", () => {
  it("has each value once", () => {
    expect(valuesIn(" a, b  b\tc,,")).toEqual(["a", "b", "c"]);
    expect(valuesIn(" , ")).toEqual([]);
    expect(valuesIn(listOf(["a", "b:c"]))).toEqual(["a", "b:c"]);
  });
});

describe("scopes and claims", () => {
  it.each([
    ["openid", true, true],
    ["ssh_publickeys", true, true],
    ["wiki:read", true, true],
    ["read-write", true, true],
    ["wiki.read", true, false],
    ["https://example.com", true, false],
    ["wiki:", false, false],
    ["a--b", false, false],
    ["é", false, false],
    ["a/b", false, false],
    ["", false, false],
  ])("%s", (text, scope, claim) => {
    expect(isScope(text)).toBe(scope);
    expect(isClaim(text)).toBe(claim);
  });
});

describe("addresses", () => {
  const HOME = "https://wiki.example/";

  it.each([
    ["https://wiki.example/callback", null],
    ["com.example.wiki:/callback", null],
    ["http://localhost:8080/callback", null],
    ["http://127.0.0.1/", null],
    ["http://[::1]:8080/", null],
    ["urn:ietf:wg:oauth:2.0:oob", null],
    ["urn:", "invalid"],
    ["wiki.example", "invalid"],
    ["https://", "invalid"],
    ["file:///callback", "invalid"],
    ["javascript:/callback", "invalid"],
    // This is more likely to be an address without its scheme.
    ["localhost:8080", "invalid"],
    ["https://wiki.example/a b", "invalid"],
    ["", "invalid"],
    ["https://wiki.example/#a", "fragment"],
    ["https://wiki.example/a#", "fragment"],
    ["https://wiki.example", "exists"],
    ["HTTPS://WIKI.example/", "exists"],
    ["http://wiki.example/", "insecure"],
    ["http://localhost.example/", "insecure"],
  ] as const)("%s", (address, problem) => {
    expect(addressProblem(address, [HOME])).toBe(problem);
  });

  it("can be without https if all others are too", () => {
    expect(addressProblem("http://wiki.example/callback", ["http://wiki.example/"])).toBeNull();
  });

  it("is compared without the fragment of another one", () => {
    expect(addressProblem(HOME, [`${HOME}#home`])).toBe("exists");
  });

  it("has to be secure if another one is", () => {
    const [plain, local] = ["http://wiki.example/", "http://localhost/"];
    expect(isInsecure(plain, [plain, local])).toBe(false);
    expect([plain, local, HOME].map((each) => isInsecure(each, [plain, local, HOME]))).toEqual([
      true,
      false,
      false,
    ]);
  });

  it("must be on the web for a home page", () => {
    expect(["https://a.example", "http://a.example/x"].every(isWebAddress)).toBe(true);
    expect(["a.example", "com.example:/a", "https://"].some(isWebAddress)).toBe(false);
  });
});

it("knows which resources come from the home page", () => {
  const home = "https://mail.example.com/start";
  expect(isHomeResource("https://mail.example.com", home)).toBe(true);
  expect(isHomeResource("https://mail.example.com/", home)).toBe(true);
  expect(isHomeResource("https://mail.example.com/start", home)).toBe(false);
  expect(isHomeResource("http://mail.example.com", "http://mail.example.com/")).toBe(false);
  expect(isHomeResource("https://mail.example.com", undefined)).toBe(false);
});

describe("resourceProblem", () => {
  const existing = ["https://api.example.com/v1"];

  it.each([
    "https://api.example.com",
    "https://api.example.com/v1/",
    "https://API.example.com/v1",
    "https://api.example.com/teams/Engineering%2FRead?version=1&all=*",
    "https://[::1]:8443/",
    "imaps://mail.example.com:993",
    "urn:example:mail",
    "mail.example.com",
    "xn--bcher-kva.example.com",
  ])("accepts %s", (text) => {
    expect(resourceProblem(text, existing)).toBeNull();
  });

  it.each([
    "",
    "api",
    "api.example.com/v1",
    "mail.example.com:993",
    "Mail.example.com",
    "mail.example.com.",
    "bücher.example.com",
    "*.example.com",
    "_imap.example.com",
    "192.0.2.1",
    "192.0.513",
    `${"a".repeat(64)}.example.com`,
    "https:",
    "https://",
    "https:api.example.com",
    "imaps:///inbox",
    "file://localhost/srv/mail",
    "https://user@api.example.com",
    "https://*.example.com",
    "https://api.example.com/a b",
    "https://api.example.com/é",
    "https://api.example.com/%2",
    "https://api.example.com/[1]",
  ])("refuses %s", (text) => {
    expect(resourceProblem(text, existing)).toBe("invalid");
  });

  it("knows which addresses have another form", () => {
    for (const address of ["https://a.example", "https://A.example:443/", "HTTPS://a.example"]) {
      expect(hasOtherForm(address)).toBe(true);
    }
    for (const address of ["https://a.example/b", "https://a.example/b/..", "http://a.example"]) {
      expect(hasOtherForm(address)).toBe(false);
    }
  });

  it("accepts an ID in lowercase if applications can use one", () => {
    const id = "00000002-0000-0ff1-ce00-000000000000";
    expect(resourceProblem(id, existing)).toBe("invalid");
    expect(resourceProblem(id, existing, true)).toBeNull();
    expect(resourceProblem(id.toUpperCase(), existing, true)).toBe("uppercase");
    expect(resourceProblem(id, [id], true)).toBe("exists");
  });

  it("explains a fragment and an address that is there already", () => {
    expect(resourceProblem("https://api.example.com/#a", existing)).toBe("fragment");
    expect(resourceProblem("https://api.example.com/v1", existing)).toBe("exists");
  });
});
