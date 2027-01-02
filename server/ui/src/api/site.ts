import * as v from "valibot";
import { OptionalSiteBranding } from "./branding";
import { request } from "./request";

const Site = v.object({
  display_name: v.string(),
  /** If true, the image is at `SITE_IMAGE`. */
  has_image: v.boolean(),
  signup_enabled: v.boolean(),
  recovery_enabled: v.boolean(),
  /** Whether people can also sign in with an email address of their account. */
  email_login_enabled: v.boolean(),
  branding: OptionalSiteBranding,
});

export type Site = v.InferOutput<typeof Site>;

export const SITE_IMAGE = "/v1/site/image";

export function getSite(signal: AbortSignal): Promise<Site> {
  return request("GET", "/v1/site", Site, { signal });
}
