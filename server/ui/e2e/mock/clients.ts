import * as v from "valibot";

/** What only OAuth2 clients have. */
export const CLIENT_ATTRIBUTES = [
  "image",
  "key_internal_data",
  "oauth2_allow_insecure_client_disable_pkce",
  "oauth2_allow_localhost_redirect",
  "oauth2_consent_prompt_enable",
  "oauth2_grant_lifetime",
  "oauth2_id_token_algorithm",
  "oauth2_prefer_short_username",
  "oauth2_refresh_token_expiry",
  "oauth2_refresh_token_reuse",
  "oauth2_rs_adfs_client_id",
  "oauth2_rs_adfs_compat",
  "oauth2_rs_basic_secret",
  "oauth2_rs_claim_map",
  "oauth2_rs_origin",
  "oauth2_rs_origin_landing",
  "oauth2_rs_resource_indicators",
  "oauth2_rs_scope_map",
  "oauth2_rs_sup_scope_map",
];

const TEXTS = v.array(v.string());
const FORMATS = { array: ";", csv: ",", ssv: " " };
const Scopes = v.optional(v.array(v.object({ group: v.string(), scopes: TEXTS })), []);
const Claims = v.optional(
  v.array(v.object({ group: v.string(), claim: v.string(), joinChar: v.string(), values: TEXTS })),
  [],
);
const Keys = v.array(
  v.object({ keyId: v.string(), usage: v.string(), status: v.string(), validFrom: v.string() }),
);

/** Makes a change to one of these as kanidmd does. `/v1/oauth2/{uuid}/{action}/{name}/{group}` */
export function changeClient(
  entry: Record<string, unknown>,
  {
    method,
    action,
    name,
    group = "",
    body,
  }: {
    method: string;
    action: string;
    name: string | undefined;
    group: string | undefined;
    body: unknown;
  },
): void {
  const isRemoving = method === "DELETE";
  /** Without values, an entry doesn't have the attribute. */
  const set = (attribute: string, values: unknown[]) => {
    if (values.length > 0) {
      entry[attribute] = values;
    } else {
      delete entry[attribute];
    }
  };
  switch (action) {
    case "_image":
      set("image", isRemoving ? [] : ["hash"]);
      return;
    case "_scopemap":
    case "_sup_scopemap": {
      const attribute = `oauth2_rs${action.replace("scopemap", "scope_map")}`;
      const others = v.parse(Scopes, entry[attribute]).filter((other) => other.group !== group);
      set(attribute, isRemoving ? others : [...others, { group, scopes: v.parse(TEXTS, body) }]);
      return;
    }
    case "_claimmap": {
      const claims = v.parse(Claims, entry["oauth2_rs_claim_map"]);
      const isSame = ({ claim }: { claim: string }) => claim === name;
      if (!group) {
        const joinChar = FORMATS[v.parse(v.picklist(["array", "csv", "ssv"]), body)];
        // A new claim is not visible until it has a group.
        entry["newFormat"] = joinChar;
        set(
          "oauth2_rs_claim_map",
          claims.map((claim) => (isSame(claim) ? { ...claim, joinChar } : claim)),
        );
        return;
      }
      const others = claims.filter((claim) => !isSame(claim) || claim.group !== group);
      const joinChar =
        claims.find(isSame)?.joinChar ?? v.parse(v.optional(v.string(), ";"), entry["newFormat"]);
      const values = isRemoving ? [] : v.parse(TEXTS, body);
      set("oauth2_rs_claim_map", [
        ...others,
        ...(isRemoving ? [] : [{ group, claim: name, joinChar, values }]),
      ]);
      return;
    }
    default:
      changeAttribute(entry, name ?? "", isRemoving, body, set);
  }
}

function changeAttribute(
  entry: Record<string, unknown>,
  name: string,
  isRemoving: boolean,
  body: unknown,
  set: (attribute: string, values: unknown[]) => void,
): void {
  const keys = v.parse(Keys, entry["key_internal_data"]);
  const [value = ""] = v.parse(v.nullable(TEXTS), body) ?? [];
  switch (name) {
    case "oauth2_rs_basic_secret":
      entry[name] = "synthetic-secret-2";
      return;
    case "key_action_rotate": {
      const now = new Date().toISOString();
      const validFrom = value > now ? value : now;
      set("key_internal_data", [
        ...keys,
        ...keys
          .filter(({ status }) => status === "valid")
          .map((key, index) => ({ ...key, keyId: `new${index}`, validFrom })),
      ]);
      return;
    }
    case "key_action_revoke":
      set(
        "key_internal_data",
        keys.map((key) => (key.keyId === value ? { ...key, status: "revoked" } : key)),
      );
      return;
    case "oauth2_rs_resource_indicators": {
      const old = v.parse(v.optional(v.union([v.string(), TEXTS]), []), entry[name]);
      const others = [old].flat().filter((other) => other !== value);
      set(name, isRemoving ? others : [...others, value]);
      const [only, ...more] = others.concat(isRemoving ? [] : value);
      // In SCIM, one value of this kind is not in a list.
      if (only !== undefined && more.length === 0) {
        entry[name] = only;
      }
      return;
    }
    default: {
      const others = v.parse(v.optional(TEXTS, []), entry[name]).filter((old) => old !== value);
      set(name, isRemoving ? others : [...others, value]);
    }
  }
}
