import * as v from "valibot";
import { request } from "./request";

/**
 * What only OAuth2 clients have. These are applications that people sign in to with their account
 * here. See "OAuth2 clients" in the web client and HTTP API design.
 */

const Group = { group: v.string(), groupUuid: v.string() };
const referenceOf = ({ group, groupUuid }: { group: string; groupUuid: string }) => ({
  uuid: groupUuid,
  /** The SPN, also of a group that the user can't see. */
  value: group,
});

const ScopeMap = v.optional(
  v.array(
    v.pipe(
      v.object({ ...Group, scopes: v.array(v.string()) }),
      v.transform(({ scopes, ...group }) => ({ group: referenceOf(group), scopes })),
    ),
  ),
  [],
);
/** The scopes for the members of a group. */
export type GroupScopes = v.InferOutput<typeof ScopeMap>[number];

/** How an application gets several values of a claim. */
export type ClaimFormat = "array" | "csv" | "ssv";

const FORMATS = { ";": "array", ",": "csv", " ": "ssv" } as const satisfies Record<
  string,
  ClaimFormat
>;

const ClaimMap = v.optional(
  v.array(
    v.pipe(
      v.object({
        ...Group,
        claim: v.string(),
        joinChar: v.pipe(
          v.picklist([";", ",", " "]),
          v.transform((join) => FORMATS[join]),
        ),
        values: v.array(v.string()),
      }),
      v.transform(({ claim, joinChar, values, ...group }) => ({
        claim,
        format: joinChar,
        group: referenceOf(group),
        values,
      })),
    ),
  ),
  [],
);
type ClaimEntry = v.InferOutput<typeof ClaimMap>[number];
/** The values of a claim for the members of a group. */
export type GroupValues = Pick<ClaimEntry, "group" | "values">;
export interface Claim {
  name: string;
  format: ClaimFormat;
  groups: GroupValues[];
}

const Key = v.object({
  keyId: v.string(),
  status: v.picklist(["valid", "retained", "revoked"]),
  /** The algorithm, which shows what the key is for. */
  usage: v.string(),
  validFrom: v.string(),
});
export type Key = v.InferOutput<typeof Key>;

/** SCIM has one value of this kind on its own, and several as a list. */
const Texts = v.optional(
  v.union([
    v.array(v.string()),
    v.pipe(
      v.string(),
      v.transform((text) => [text]),
    ),
  ]),
  [],
);

/** The attributes as they are in SCIM. */
export const ClientAttributes = v.object({
  oauth2_rs_origin: v.optional(v.array(v.string()), []),
  oauth2_rs_resource_indicators: Texts,
  oauth2_rs_adfs_client_id: v.optional(v.array(v.string()), []),
  oauth2_rs_scope_map: ScopeMap,
  oauth2_rs_sup_scope_map: ScopeMap,
  oauth2_rs_claim_map: ClaimMap,
  key_internal_data: v.optional(v.array(Key), []),
  // Hashes of the images.
  image: v.optional(v.array(v.string()), []),
});

export interface OAuth2Client {
  /** Where people can be sent after they sign in, other than to the home page. */
  addresses: string[];
  /** Other services that the application can ask for access to. */
  resources: string[];
  /** Client IDs that applications have built in, which only the ADFS endpoints accept. */
  fixedIds: string[];
  scopes: GroupScopes[];
  extraScopes: GroupScopes[];
  claims: Claim[];
  keys: Key[];
  /** The address of the image, which is another one if the image changes. */
  image: string | null;
}

export const NO_CLIENT: OAuth2Client = {
  addresses: [],
  resources: [],
  fixedIds: [],
  scopes: [],
  extraScopes: [],
  claims: [],
  keys: [],
  image: null,
};

export function clientOf(
  uuid: string,
  attributes: v.InferOutput<typeof ClientAttributes>,
): OAuth2Client {
  const claims = new Map<string, Claim>();
  for (const { claim: name, format, group, values } of attributes.oauth2_rs_claim_map) {
    const { groups } = claims.get(name) ?? { groups: [] };
    claims.set(name, { name, format, groups: [...groups, { group, values }] });
  }
  const [hash] = attributes.image;
  return {
    addresses: attributes.oauth2_rs_origin,
    resources: attributes.oauth2_rs_resource_indicators,
    fixedIds: attributes.oauth2_rs_adfs_client_id,
    scopes: attributes.oauth2_rs_scope_map,
    extraScopes: attributes.oauth2_rs_sup_scope_map,
    claims: [...claims.values()],
    keys: attributes.key_internal_data,
    image: hash ? `${pathOf(uuid, "_image")}?${encodeURIComponent(hash)}` : null,
  };
}

const pathOf = (uuid: string, ...parts: string[]) =>
  `/v1/oauth2/${[uuid, ...parts].map(encodeURIComponent).join("/")}` as const;

/** Make a change that the server answers with nothing. */
const send = (method: "POST" | "DELETE", path: ReturnType<typeof pathOf>, body?: unknown) =>
  request(method, path, v.null(), { body });

export const addAddress = (uuid: string, address: string): Promise<null> =>
  send("POST", pathOf(uuid, "_attr", "oauth2_rs_origin"), [address]);

export const removeAddress = (uuid: string, address: string): Promise<null> =>
  send("DELETE", pathOf(uuid, "_attr", "oauth2_rs_origin"), [address]);

export const addResource = (uuid: string, address: string): Promise<null> =>
  send("POST", pathOf(uuid, "_attr", "oauth2_rs_resource_indicators"), [address]);

export const removeResource = (uuid: string, address: string): Promise<null> =>
  send("DELETE", pathOf(uuid, "_attr", "oauth2_rs_resource_indicators"), [address]);

export const addFixedId = (uuid: string, id: string): Promise<null> =>
  send("POST", pathOf(uuid, "_attr", "oauth2_rs_adfs_client_id"), [id]);

export const removeFixedId = (uuid: string, id: string): Promise<null> =>
  send("DELETE", pathOf(uuid, "_attr", "oauth2_rs_adfs_client_id"), [id]);

/** Null if the user can't see it. */
export const getSecret = (uuid: string, signal: AbortSignal): Promise<string | null> =>
  request("GET", pathOf(uuid, "_basic_secret"), v.nullable(v.string()), {
    signal,
    hasSecret: true,
  });

/** The server makes a new one. */
export const replaceSecret = (uuid: string): Promise<null> =>
  send("DELETE", pathOf(uuid, "_attr", "oauth2_rs_basic_secret"));

export function setImage(uuid: string, image: File): Promise<null> {
  const form = new FormData();
  form.append("image", image);
  return send("POST", pathOf(uuid, "_image"), form);
}

export const removeImage = (uuid: string): Promise<null> => send("DELETE", pathOf(uuid, "_image"));

/** Scopes that let people sign in, or extra ones. */
export type ScopeMapName = "_scopemap" | "_sup_scopemap";

/** Set all of the scopes for a group. In these, `group` is a name or UUID. */
export const setScopes = (
  uuid: string,
  map: ScopeMapName,
  group: string,
  scopes: string[],
): Promise<null> => send("POST", pathOf(uuid, map, group), scopes);

export const removeScopes = (uuid: string, map: ScopeMapName, group: string): Promise<null> =>
  send("DELETE", pathOf(uuid, map, group));

export const setClaimFormat = (uuid: string, claim: string, format: ClaimFormat): Promise<null> =>
  send("POST", pathOf(uuid, "_claimmap", claim), format);

/** Set all of the values of a claim for a group. */
export const setClaimValues = (
  uuid: string,
  claim: string,
  group: string,
  values: string[],
): Promise<null> => send("POST", pathOf(uuid, "_claimmap", claim, group), values);

/** A claim without groups does not exist. */
export const removeClaimValues = (uuid: string, claim: string, group: string): Promise<null> =>
  send("DELETE", pathOf(uuid, "_claimmap", claim, group));

/**
 * Create keys that take over from the current ones at this time, or now if there is none. The server
 * uses its own clock for a time in the past.
 */
export const replaceKeys = (uuid: string, at: Date | null): Promise<null> =>
  send("POST", pathOf(uuid, "_attr", "key_action_rotate"), [(at ?? new Date(0)).toISOString()]);

/** The server replaces a key that was in use. */
export const revokeKey = (uuid: string, keyId: string): Promise<null> =>
  send("POST", pathOf(uuid, "_attr", "key_action_revoke"), [keyId]);
