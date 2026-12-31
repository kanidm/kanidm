import { isRefusedScheme } from "@/api/authorise";
import { parseUrl } from "@/api/url";
import { parseUuid } from "@/api/uuid";

/** What the server accepts as a scope. */
const SCOPE = /^[0-9a-zA-Z_]+(?:(?:[:\-.]|:\/\/)[0-9a-zA-Z_]+)*$/;
/** What the server accepts as the name or a value of an extra claim. */
const CLAIM = /^[0-9a-zA-Z_]+(?:[:-][0-9a-zA-Z_]+)*$/;

export const isScope = (text: string): boolean => SCOPE.test(text);
export const isClaim = (text: string): boolean => CLAIM.test(text);

/** The claims that the server writes itself, whatever the groups of a user are. */
const OWN_CLAIMS = new Set([
  "iss",
  "sub",
  "aud",
  "exp",
  "nbf",
  "iat",
  "auth_time",
  "nonce",
  "azp",
  "jti",
  "scopes",
  "name",
  "preferred_username",
  "email",
  "email_verified",
  "updated_at",
]);
export const isOwnClaim = (name: string): boolean => OWN_CLAIMS.has(name);

/** The different values in a text, which spaces or commas separate. */
export const valuesIn = (text: string): string[] => [
  ...new Set(text.split(/[\s,]+/).filter(Boolean)),
];

/** The opposite. */
export const listOf = (values: string[]): string => values.join(", ");

const LOOPBACK = /^(?:localhost|127(?:\.\d+){3}|\[::1\])$/;

export const isWebAddress = (text: string): boolean =>
  /^https?:\/\/\S+$/i.test(text) && parseUrl(text) !== null;

/**
 * Whether the server refuses to send people to an address because it uses `http`. If any address
 * uses `https`, the others have to as well, except on the device of the user.
 */
export function isInsecure(address: string, all: string[]): boolean {
  const url = parseUrl(address);
  return (
    url?.protocol === "http:" &&
    !LOOPBACK.test(url.hostname) &&
    all.some((other) => parseUrl(other)?.protocol === "https:")
  );
}

/** An address as the server compares it. */
export const withoutFragment = (address: string): string => address.replace(/#.*$/, "");

/**
 * Why the server would not send people to an address, or null if it would. It ignores a
 * fragment, so the address of the application would not match.
 */
export function addressProblem(
  text: string,
  existing: string[],
): "invalid" | "fragment" | "exists" | "insecure" | null {
  // An application on a device can have its own scheme, or a URN such as
  // `urn:ietf:wg:oauth:2.0:oob` if it reads the answer itself.
  const url = /^(?:[a-z][a-z0-9+.-]*:\/|urn:)\S+$/i.test(text) ? parseUrl(text) : null;
  if (!url || isRefusedScheme(url.protocol)) {
    return "invalid";
  }
  if (url.href.includes("#")) {
    return "fragment";
  }
  if (existing.some((address) => parseUrl(withoutFragment(address))?.href === url.href)) {
    return "exists";
  }
  return isInsecure(text, existing) ? "insecure" : null;
}

/** An address with a host, or one without such as `urn:example:mail`. */
const RESOURCE =
  /^([a-z][a-z0-9+.-]*):(?:\/\/([^/?]+))?((?:[\w.~:/?@!$&'()*+,;=-]|%[0-9a-f]{2})*)$/i;
const AUTHORITY = /^(?:[\w.~:[\]!$&'()+,;=-]|%[0-9a-f]{2})+$/i;
const NEEDS_HOST = /^(?:https?|ftp|wss?)$/i;

/**
 * The name of a server, which mail applications use for protocols such as IMAP. The server only
 * accepts one form, because applications have to send the same text.
 */
const HOST_NAME =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?!\d+$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const isHostName = (text: string): boolean =>
  HOST_NAME.test(text) && parseUrl(`https://${text}`)?.hostname === text;

/** The address of the home page, which the ADFS endpoints also accept as a resource. */
export function homeResourceOf(homePage: string | undefined): string | null {
  const home = parseUrl(homePage ?? "");
  return home?.protocol === "https:" ? home.origin : null;
}

/** Whether the ADFS endpoints accept this text with and without a slash at the end. */
export const hasOtherForm = (address: string): boolean => /^https:\/\/[^/\\?#]+\/?$/i.test(address);

/** The other form of the address of a server, which is the same resource for the ADFS endpoints. */
export const otherFormOf = (address: string): string =>
  address.endsWith("/") ? address.slice(0, -1) : `${address}/`;

/** They accept it with or without a slash. */
export function isHomeResource(address: string, homePage: string | undefined): boolean {
  const home = homeResourceOf(homePage);
  return home !== null && [home, otherFormOf(home)].includes(address);
}

/**
 * Why the server would refuse a resource, or null if it would not. Applications have to send exactly
 * the same text, so this doesn't treat any addresses as equal. The server always accepts the UUID of
 * an application, but it only works for the ADFS endpoints.
 */
export function resourceProblem(
  text: string,
  existing: string[],
  canBeId = false,
): "invalid" | "uppercase" | "fragment" | "exists" | null {
  if (text.includes("#")) {
    return "fragment";
  }
  const isId = canBeId && parseUuid(text) !== null;
  if (isId && text !== text.toLowerCase()) {
    return "uppercase";
  }
  if (isHostName(text) || isId) {
    return existing.includes(text) ? "exists" : null;
  }
  const [, scheme = "", authority, rest = ""] = RESOURCE.exec(text) ?? [];
  const isValid =
    authority === undefined
      ? // The server accepts `mail.example.com:993`, but takes the host for a scheme.
        !NEEDS_HOST.test(scheme) && !/^(?:\/\/.*|\d*)$/.test(rest)
      : // The server needs a host, which `file://localhost` doesn't have once it is parsed.
        AUTHORITY.test(authority) && !!parseUrl(text)?.host;
  if (!isValid || !parseUrl(text)) {
    return "invalid";
  }
  return existing.includes(text) ? "exists" : null;
}
