import { describe, expect, it } from "vitest";
import type { Entry, TextAttribute } from "@/api/entry";
import { NO_CLIENT } from "@/api/oauth2Clients";
import { changesOf, draftOf } from "./changes";

const [main, other] = [
  { value: "alice@example.com", primary: true },
  { value: "alice@example.org", primary: false },
];
const entry: Entry = {
  uuid: "11111111-2222-4333-8444-555555555555",
  classes: [],
  texts: {
    name: "alice",
    displayname: "Alice",
    account_expire: "2030-05-01T10:20:30Z",
    ext_team: "A",
  },
  mail: [main, other],
  managedBy: null,
  members: [],
  groups: [],
  customFields: [],
  client: NO_CLIENT,
  tokens: [],
  canSee: () => true,
  canChange: (attribute) => attribute !== "ext_fixed",
  canSet: () => false,
  canRemove: () => false,
  canDelete: false,
};
const ATTRIBUTES: TextAttribute[] = [
  "name",
  "displayname",
  "legalname",
  "account_expire",
  "ext_fixed",
  "ext_floor",
  "ext_team",
];
const draft = draftOf(entry);
const withTexts = (texts: Entry["texts"]) =>
  changesOf(entry, { ...draft, texts: { ...draft.texts, ...texts } }, ATTRIBUTES);
const withMail = (mail: Entry["mail"]) => changesOf(entry, { ...draft, mail }, ATTRIBUTES);

describe("changesOf", () => {
  it("is empty without changes", () => {
    // The form has no seconds, but they stay.
    expect(changesOf(entry, draft, ATTRIBUTES)).toEqual({});
    expect(withTexts({ legalname: "" })).toEqual({});
    // The order of addresses means nothing.
    expect(withMail([other, main])).toEqual({});
  });

  it("only has what changed", () => {
    expect(withTexts({ displayname: " Alice B " })).toEqual({ displayname: "Alice B" });
    expect(withTexts({ ext_team: "", ext_floor: "3" })).toEqual({
      ext_team: null,
      ext_floor: "3",
    });
  });

  it("has dates in UTC", () => {
    const local = "2031-02-03T04:05";
    expect(withTexts({ account_expire: local })).toEqual({
      account_expire: new Date(local).toISOString(),
    });
    expect(withTexts({ account_expire: "" })).toEqual({ account_expire: null });
  });

  it("never has what the user can't change or what isn't in the form", () => {
    expect(withTexts({ ext_fixed: "x", description: "x" })).toEqual({});
  });

  it("has every address if one changed", () => {
    const mail = [
      { ...main, primary: false },
      { ...other, primary: true },
    ];
    expect(withMail(mail)).toEqual({ mail });
    expect(withMail([])).toEqual({ mail: null });
  });

  it("has a repeated address once", () => {
    const repeated = [
      { ...main, primary: false },
      { value: " alice@example.com ", primary: true },
    ];
    expect(withMail(repeated)).toEqual({ mail: [main] });
  });

  it("has durations in seconds", () => {
    const client = { ...entry, texts: { oauth2_refresh_token_expiry: "5400" } };
    const attribute = "oauth2_refresh_token_expiry";
    const withHours = (hours: string) =>
      changesOf(client, { texts: { [attribute]: hours }, mail: entry.mail }, [attribute]);
    expect(draftOf(client).texts).toEqual({ [attribute]: "1.5" });
    expect(withHours("1.5")).toEqual({});
    expect(withHours("0.1")).toEqual({ [attribute]: "360" });
    expect(withHours("")).toEqual({ [attribute]: null });
    const days = "oauth2_grant_lifetime";
    const longer = { texts: { [days]: "90" }, mail: entry.mail };
    expect(draftOf({ ...entry, texts: { [days]: "43200" } }).texts).toEqual({ [days]: "0.5" });
    expect(changesOf(entry, longer, [days])).toEqual({ [days]: "7776000" });
    const reuse = "oauth2_refresh_token_reuse";
    const day = { texts: { [reuse]: "24" }, mail: entry.mail };
    expect(draftOf({ ...entry, texts: { [reuse]: "86400" } }).texts).toEqual({ [reuse]: "24" });
    expect(changesOf(entry, day, [reuse])).toEqual({ [reuse]: "86400" });
  });
});
