import { expect, it } from "vitest";
import type { Key } from "@/api/oauth2Clients";
import { stateOf } from "./keys";

const NOW = Date.parse("2030-01-02T00:00:00Z");
const key = (keyId: string, validFrom: string, status: Key["status"] = "valid"): Key => ({
  keyId,
  validFrom,
  status,
  usage: "jws_es256",
});

it("is in use if it is the latest of its algorithm that has started", () => {
  const keys = [
    key("first", "1970-01-01T00:00:00Z"),
    key("current", "2030-01-01T00:00:00Z"),
    key("next", "2030-01-03T00:00:00Z"),
    key("retained", "2030-01-01T12:00:00Z", "retained"),
    // This doesn't leave the application without a key.
    key("revoked", "2030-01-01T18:00:00Z", "revoked"),
    { ...key("other", "1970-01-01T00:00:00Z"), usage: "jwe_a256gcm" },
  ];
  expect(keys.map((each) => stateOf(each, keys, ["ES256"], NOW))).toEqual([
    "replaced",
    "used",
    "later",
    "replaced",
    "revoked",
    "used",
  ]);
});

it("doesn't say that a key is replaced if the user can't see whether it is in use", () => {
  const rsa = (keyId: string, validFrom: string) => ({
    ...key(keyId, validFrom),
    usage: "jws_rs256",
  });
  const keys = [
    key("standard", "1970-01-01T00:00:00Z"),
    rsa("old", "1970-01-01T00:00:00Z"),
    rsa("current", "2030-01-01T00:00:00Z"),
  ];
  expect(keys.map((each) => stateOf(each, keys, ["ES256"], NOW, ["RS256"]))).toEqual([
    "used",
    "replaced",
    null,
  ]);
});

it("allows for a server whose clock is ahead", () => {
  const keys = [key("old", "1970-01-01T00:00:00Z"), key("new", "2030-01-02T00:00:20Z")];
  expect(keys.map((each) => stateOf(each, keys, ["ES256"], NOW))).toEqual(["replaced", "used"]);
});

it("only signs with the algorithms that are in use", () => {
  const keys = [
    key("old", "1970-01-01T00:00:00Z"),
    { ...key("new", "1970-01-01T00:00:00Z"), usage: "jws_rs256" },
    key("old and later", "2030-01-03T00:00:00Z"),
    { ...key("old encryption", "1970-01-01T00:00:00Z"), usage: "jwe_a128gcm" },
    { ...key("encryption", "1970-01-01T00:00:00Z"), usage: "jwe_a256gcm" },
  ];
  expect(keys.map((each) => stateOf(each, keys, ["RS256"], NOW))).toEqual([
    "replaced",
    "used",
    "replaced",
    "replaced",
    "used",
  ]);
  expect(keys.map((each) => stateOf(each, keys, ["ES256", "RS256"], NOW))).toEqual([
    "used",
    "used",
    "later",
    "replaced",
    "used",
  ]);
});

it("doesn't say that a key will be used if the user can't see whether it will", () => {
  const keys = [{ ...key("next", "2030-01-03T00:00:00Z"), usage: "jws_rs256" }];
  expect(stateOf(keys[0]!, keys, ["ES256"], NOW, ["RS256"])).toBeNull();
  expect(stateOf(keys[0]!, keys, ["ES256"], NOW)).toBe("replaced");
});
