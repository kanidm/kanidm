# UI branding

Status: proposed for the `andrewreid/kanidm` downstream fork. This extends the
[web client and HTTP API](web_client_api.md). It does not describe settings available today.

Baseline: `f9912fc6f95647f84ee379d0e34e0953dcb063f5`, on the 1.14 pilot line. The workspace says `1.13.0-dev`
(`Cargo.toml:2`). The target is domain level 18, patch 10 (`server/lib/src/constants/mod.rs:98-115`). Source references
below are relative to the repository root at that commit unless marked upstream.

## Recommendation

Let a domain administrator open **Settings → Branding**, preview the site at phone and desktop widths and publish one
complete theme. Keep the sign-in form, its instructions and every security decision in Kanidm. Anyone can see the
published design before signing in. Sites without branding keep their appearance after loading. Two changes apply
everywhere, a neutral initial loading screen and isolation of the site name in text.

Ship the centred version first. Add one illustrated layout only after checking the image quality, cost of the larger
domain entry and a second coordinated upgrade. Both tiers keep the same sign-in card. Neither reproduces every detail of
the design study.

| Scope                              | What the owner sees                                                                                                                                                        | Cost and limits                                                                                                                                                                                                                 |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1. Essentials (B, centred)         | Existing site name, teal surround and sidebar, ivory lettering, gold selection in navigation, a large logo, small sidebar shield and one star for the tab and home screen. | One palette, three optional PNGs, replication and an editor. No illustrations, serif type, paper or welcome banner.                                                                                                             |
| 2. Illustrated (A, split)          | A crest beside the card, a smaller mascot above it on phones, distinct help and farewell art, optional serif headings, a paper effect and an applications banner.          | Four image slots, WebP validation, responsive and accessibility tests. Approximate texture, type and framing.                                                                                                                   |
| 3. CSS or HTML templates (decline) | Could reproduce the precise gradients, ornaments, masks, positions and rewritten forms.                                                                                    | Makes the page structure a public interface. CSS can hide warnings or disguise actions. Templates can introduce inputs and destinations. Every release would need security and compatibility review for arbitrary combinations. |

**What stays different from the study.** In both layouts, even on a teal surround, the light card is white and its
primary button stays blue (`#2A3455`). The light workspace stays cool grey (`#F4F6FA`). Dark mode keeps its own card,
primary and workspace colours. Gold is for the navigation selection and any links directly on teal. The form and its
links never sit directly on the branded background (`server/ui/src/login/SignIn.tsx:118-123`,
`server/ui/src/components/Card.tsx:4-5`, `server/ui/src/components/ui/button.tsx:8-16`,
`server/ui/src/styles/tokens.css:8-23` and `:65-74`).

**C, booklet (defer).** An open passport puts the form on the right-hand page. Its spine, page edges and crops demand
specially composed artwork. Long forms, zoom, the on-screen keyboard and narrow displays need a separate reflow design.
If demand warrants it, reuse the same slots in a tested client layout. None of A, B or C needs arbitrary CSS.

Use the study's 54/46 split and 830 CSS pixel stacking point as references. Let the client choose the breakpoint. Use
synthetic examples in tests and the book. No family artwork, prototype code or default family theme ships.

## What the fork does today

### Settings and access

1. Navigation offers `/ui/settings` from `domain.view`. The page checks visibility of `domain_allow_email_login`, the
   only setting, and uses the session and effective access for editing. It invalidates the site query even if the result
   is uncertain (`server/ui/src/layout/Navigation.tsx:71-76`, `server/ui/src/pages/SettingsPage.tsx:17-56`).
2. `GET /v1/self/_administration` passes the caller to the read actor. The query checks whether a search profile covers
   that attribute on the domain UUID. It always returns false for domain creation
   (`server/core/src/https/v1.rs:2972-2992`, `server/core/src/actors/v1_read.rs:1494-1507`,
   `server/lib/src/server/administration.rs:94-101` and `:132-156`).
3. The client reads `GET /scim/v1/Entry/00000000-0000-0000-0000-ffffff000025?extAccessCheck=true`. It checks search,
   modify-present and modify-remove before offering replacement. `PUT /scim/v1/Entry` sends the UUID and only the
   changed setting (`server/ui/src/api/entry.ts:151-156` and `:191-205`). The SCIM handlers call the authenticated read
   and write actors (`server/core/src/https/v1_scim.rs:406-417` and `:456-474`,
   `server/core/src/actors/v1_scim.rs:485-511` and `:573-605`). The write validates the changes, checks batch modify
   access as the caller, reads back the filtered entry and commits (`server/lib/src/server/scim.rs:162-211`,
   `server/lib/src/server/batch_modify.rs:60-101`).
4. That UUID is `UUID_DOMAIN_INFO` (`server/lib/src/constants/uuids.rs:429-430`). The compiled 1.14 schema extends the
   1.13 definitions. It adds the optional Boolean to `DomainInfo` and patch 9 adds search, present and remove to
   `idm_acp_domain_admin` (`server/lib/src/server/migrations.rs:1094-1104`, `:1183-1191`, `:1218-1226`, `:1357-1368`).
   An absent value means false (`server/lib/src/server/mod.rs:2989-3006`).

The same entry already has an optional indexed UTF-8 `domain_display_name` and an optional `image` of syntax `Image`.
Both are single-valued and replicated by default (`server/lib/src/migration_data/dl_1_13/schema.rs:132-140`, `:830-836`,
`:1289-1306`, `server/lib/src/schema.rs:66-71` and `:98-120`). The profile targets the live domain UUID and gives
`domain_admins` search and both modify rights for these fields. It includes `system_admins` through group membership.
`idm_admins` is a separate group (`server/lib/src/migration_data/dl_1_13/access.rs:736-794`,
`server/lib/src/migration_data/dl_1_13/groups.rs:88-105` and `:130-139`). Scope and the protected domain attribute list
further constrain profile grants (`server/lib/src/server/access/modify.rs:206-223`, `:257-290`, `:433-453`).

The [existing CLI](../../customising.md) sets the name with `PUT /v1/domain/_attr/domain_display_name`. The handler
fixes the target and the write actor replaces the value as the caller (`libs/client/src/lib.rs:2022-2032`,
`server/core/src/https/v1.rs:2668-2687`, `server/core/src/actors/v1_write.rs:1112-1134` and `:49-93`). The fallback is
`Kanidm <domain name>`. This name also supplies the WebAuthn relying party name at start-up and the issuer in credential
updates (`server/lib/src/server/mod.rs:3173-3187`, `server/lib/src/idm/server.rs:184-190` and `:218-219`,
`server/lib/src/idm/credupdatesession.rs:1023-1030`). Changing it for a decorative heading would have other effects.

### Images

- `POST` (multipart) and `DELETE /v1/domain/_image` use the domain UUID. The equivalent `/v1/oauth2/{rs_name}/_image`
  operations use a resource server filter. Both call `handle_image_update`, which validates the identity and image,
  purges or replaces `image`, checks modify access and commits (`server/core/src/https/v1_domain.rs:42-134`,
  `server/core/src/https/v1_oauth2.rs:482-493` and `:553-606`, `server/core/src/actors/v1_write.rs:1302-1344`,
  `server/lib/src/server/modify.rs:82-96`).
- OAuth2 clients have their own `image` and management profile for `idm_oauth2_admins`
  (`server/lib/src/migration_data/dl_1_13/schema.rs:1354-1362`,
  `server/lib/src/migration_data/dl_1_13/access.rs:573-611` and `:636-660`). Their image GET authenticates and searches
  with attribute filtering. An absent or invisible image yields 404 (`server/core/src/https/v1_oauth2.rs:514-532`,
  `server/core/src/actors/v1_read.rs:404-431`). `GET /v1/site/image` is public and returns 404 if unset
  (`server/core/src/https/v1_domain.rs:31-39`).
- The validator accepts up to and including 256 KiB. PNG, JPEG, GIF and WebP take different validation paths with 1024 ×
  1024 limits. PNG and JPEG also check for trailers. SVG goes through UTF-8 and `svg::read`, with no equivalent
  dimension or active-content check there (`server/lib/src/valueset/image/mod.rs:21-45` and `:98-204`,
  `server/lib/src/valueset/image/png.rs:62-96`). SCIM returns hashes. The database stores the filename, format and bytes
  (`server/lib/src/valueset/image/mod.rs:378-407`).
- Both GETs serve the bytes with the stored media type and a separate sandbox policy allowing inline styles and data
  images. Both use `Cache-Control: no-store, no-cache, max-age=0` and `Pragma: no-cache`. The response helper sets no
  ETag (`server/core/src/https/generic.rs:21-34`, `server/core/src/https/v1_session.rs:143-148`,
  `server/core/src/https/v1.rs:3365-3368` and `:3681-3682`, `server/core/src/https/middleware/caching.rs:8-24`).

### Before sign-in

A domain change marks the transaction for reload. The database and in-memory domain information publish together
(`server/lib/src/server/modify.rs:272-279`, `server/lib/src/server/batch_modify.rs:248-255`,
`server/lib/src/server/mod.rs:3170-3214`, `:3449-3451`, `:3586-3597`). The `DomainInfo` extractor reads that snapshot
through the read actor (`server/core/src/https/extractors/mod.rs:169-180`,
`server/core/src/actors/v1_read.rs:1604-1606`).

- Public `GET /v1/site` returns only `display_name`, `has_image`, `signup_enabled`, `recovery_enabled` and
  `email_login_enabled`. `GET /v1/session` can answer anonymous or expired. The login page waits for both, uses the site
  image or packaged logo and starts login with `POST /v1/auth` (`server/core/src/https/v1_session.rs:97-105` and
  `:118-148`, `server/ui/src/pages/LoginPage.tsx:15-38`, `server/ui/src/layout/SiteLogo.tsx:7-40`,
  `server/ui/src/api/auth.ts:142`). Public signup and recovery use separate challenge and request operations
  (`server/ui/src/api/accountRequest.ts:43-55`). None needs a domain entry search.
- `make build/web-client` installs the frozen packages and runs Vite into `server/core/static/web-client`
  (`Makefile:52-55`, `server/ui/dev/build.ts:8-12` and `:25-33`). The server serves a non-cacheable index under `/ui`
  and immutable hashed assets for a year. Missing assets are not cached (`server/core/src/https/web_client.rs:19-67`).
  The index links a bundled SVG favicon and PNG touch icon. It has no manifest link (`server/ui/index.html:5-16`).
- `startTheme` runs before React. The `kanidm-theme` preference follows light, dark or system, including changes in
  other tabs. The CSS separates hero, sidebar, primary, focus, status and editing colours and uses IBM Plex
  (`server/ui/src/main.tsx:1-31`, `server/ui/src/theme/theme.ts:3-51`, `server/ui/src/styles/tokens.css:8-86`). The
  public layout centres a large logo above the sign-in card and draws a decorative rosette
  (`server/ui/src/layout/PublicLayout.tsx:6-15`, `server/ui/src/layout/Rosette.tsx:6-14`,
  `server/ui/src/login/SignIn.tsx:118-123`, `server/ui/src/components/Card.tsx:4-5`). Both logo sizes use the same site
  image. At the default spacing and a 16 px root size, padding leaves about 88 px of height on the white sign-in plate
  and 32 px in the sidebar (`server/ui/src/layout/SiteLogo.tsx:20-40`, `server/ui/src/styles/tokens.css:56-57`).
- The page policy defaults to none, allowing same-origin scripts, styles, connections, fonts, manifests and form
  actions. Images may also use data URLs. Bases and frame ancestors are forbidden. The server adds `nosniff`, HSTS, an
  origin referrer policy, permissions restrictions, same-origin opener and resource policies and `require-corp` for
  embedding (`server/core/src/https/middleware/security_headers.rs:13-34` and `:42-104`). Keep the origin check covering
  `/v1` and SCIM (`server/core/src/https/middleware/origin_check.rs:75-90`).

### Upstream boundary

At the inspected upstream commit `2713c79655e28e4c61f59b4cd7c89d48ab7b83a2`, `book/src/customising.md:8-64` documents
site and application names and images, and a per-server CSS mount. `server/core/templates/base.html:24` loads the
override, `server/core/static/style.js:5-18` follows the colour scheme and `server/core/src/https/mod.rs:310` routes a
web manifest. The fork removed that UI and the mount has no effect here (`book/src/customising.md:53-56`). Keep the
shared image and name operations compatible, put the new schema additions in the downstream extension and keep all
layout in `server/ui`. There is no upstream template or artwork import.

## One published theme

Add one optional attribute, `domain_ui_branding`, to `DomainInfo.systemmay`. Give it a stable fork UUID, single-valued
`PrivateBinary` syntax, replication enabled, no index, no uniqueness and no external sync writes. Use the fork's
versioned CBOR pattern (`server/lib/src/idm/scim_outbound/storage/mod.rs:66-86`). Store the format number and typed
record together, with images as byte strings. Fix field order, normalise colours, omit unset options consistently and
test byte-for-byte round trips. Derive the revision from SHA-256 of those stored bytes. It identifies content, never
ordering or authority.

Use `serde_with::Bytes` on every image byte vector in the storage type. It uses Serde's byte serializer, producing a
definite-length CBOR byte string (major type 2). The generic envelope alone would encode an ordinary `Vec<u8>` as an
array of integers (major type 4). For evenly distributed bytes, 128 KiB would take about 244 KiB before record overhead.
Both `serde_with` and `serde_cbor_2` are already direct dependencies under their workspace names
(`server/lib/Cargo.toml:57` and `:79`, `Cargo.toml:271-275`, `Cargo.lock:6536-6537` and `:6611-6612`). No separate
`serde_bytes` dependency is needed. Require a byte-for-byte match on re-encoding a stored record so that alternate
encodings cannot acquire a second revision.

`PrivateBinary` keeps the payload out of generic SCIM responses and refuses ordinary string and SCIM value writes
(`server/lib/src/valueset/binary.rs:97-115`, `server/lib/src/server/mod.rs:955`,
`server/lib/src/server/scim.rs:512-514`). It provides neither encryption nor content validation. Use the existing domain
plugin for writes. Share the checked, immutable presentation through the domain snapshot. Do no image decoding on a
public read.

### Format 1

| Field          | Accepted value                                            | If omitted                                       |
| -------------- | --------------------------------------------------------- | ------------------------------------------------ |
| `palette`      | One complete triple of `panel`, `lettering` and `accent`  | Existing colours for each mode                   |
| `logo`         | Static PNG, at most 512 × 512 and 64 KiB                  | Current domain image, then packaged logo         |
| `sidebar_mark` | Square static PNG, 32–256 pixels per side, at most 32 KiB | Same fallback chain starting with the large logo |
| `icon`         | One 180 × 180 static PNG, at most 32 KiB                  | Bundled tab and touch icons                      |

Show a new large logo up to 112 CSS pixels high without a white plate. Show a supplied square mark at 32–64 CSS pixels.
Preview each on the actual background and preserve the site name even if the art blends in. Put both legacy and packaged
fallbacks on a white plate on branded surfaces. Keep existing logo placement on unconfigured sites. The browser scales
the touch icon for the tab. Preview it at 16 and 32 pixels. Defer a separate favicon upload.

**No new text in tier 1.** Reuse `display_name` through `useSite` for login, sidebar and page titles
(`server/ui/src/layout/SiteLogo.tsx:8-17`, `server/ui/src/pages/LoginPage.tsx:19-33`,
`server/ui/src/layout/Sidebar.tsx:29-35`, `server/ui/src/layout/PageTitle.tsx:18-29`). Show it read-only in the preview
and explain the existing domain command and its WebAuthn and credential effects. A branding delegate cannot rename the
domain. Leave origin verification to the browser. A padlock or address drawn inside the sign-in page cannot vouch for
that page. Show the destination origin only in the administrator's publish confirmation.

### One palette in both modes

The existing hero is already shared, although the stock sidebar changes in dark mode. With a custom palette, use one
opaque triple in both. Accept only a literal `#` and six ASCII hexadecimal digits per colour, stored uppercase. Reject
partial triples. Require at least 4.5:1 for **both** lettering against panel and accent against panel using
[WCAG relative luminance and contrast](https://www.w3.org/TR/WCAG22/#contrast-minimum) without rounding. The server
checks this on publish and snapshot construction. The client checks it before preview and display.

Apply this mapping only when a palette is set, and only to branded navigation (including the phone menu) and the public
surround. With an image-only theme, keep stock colours and use the existing hero foreground for logo text.

| Existing properties or state                                                                     | Branded rendering                                                                                                                                                         |
| ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--sidebar`, `--hero`, `--sidebar-item-hover`                                                    | Solid panel. Hover adds an underline or an inset current-colour stroke for an icon. Preserve the selected background on hover.                                            |
| `--sidebar-foreground`, `--sidebar-item`, `--sidebar-muted`, `--hero-foreground`, `--hero-muted` | Lettering, including quiet text, icons and disabled items. Keep focus on the pending sign-out button and show a translated “Signing out…” label at full contrast.         |
| `--sidebar-item-current`, `--sidebar-item-current-foreground`                                    | Accent fill and panel text for current and pressed items. Keep a shape or weight cue. Links directly on the panel use underlined accent.                                  |
| `--sidebar-ring` and focus on the surround                                                       | Use a 3 CSS pixel lettering outline around a 2 CSS pixel panel band. Reserve solid panel space around each target. Never clip the outline. Respect forced system colours. |
| `--hero-line`                                                                                    | Same as panel. Omit the rosette on branded text surfaces. Keep decoration in the separate illustration area.                                                              |
| Illustration panel and rule                                                                      | A fixed pair selected together by the tier 2 surface option below.                                                                                                        |

No translucent fills, opacity reductions, intervening artwork or colour transitions under text or controls. Override the
existing disabled opacity, hover fill and single outline in this scope, including the theme selector and menu close
control (`server/ui/src/layout/navItem.ts:3`, `server/ui/src/layout/ThemeControl.tsx:16-26`,
`server/ui/src/layout/AppLayout.tsx:119-124`, `server/ui/src/styles/app.css:28-31`). Lettering and accent never need
contrast against one another. Each touches only panel for meaningful content. This also exceeds the
[3:1 requirement for non-text indicators](https://www.w3.org/TR/WCAG22/#non-text-contrast).

Scope the mappings to the elements that paint each surface. Only the three new inputs belong on the root. Check these
boundaries explicitly.

- Keep the profile banner, rosette and initials on the original hero colours
  (`server/ui/src/pages/ProfilePage.tsx:68-80`). A global hero override could put yellow initials on white at just
  1.07:1.
- Give the skip link panel text on accent, the same two-tone focus treatment and an opaque panel backing with space
  outside the outline, even over the phone header. It sits outside the sidebar
  (`server/ui/src/layout/AppLayout.tsx:26-34`). A panel of `#5F7EE8` with black lettering passes the text check but
  would conceal a stock light focus ring of that colour.
- On the credential editor's card header put a branding mark or branding logo on a plate in the navigation panel colour,
  including the active sidebar colour when no palette is set. Keep legacy and packaged plates white
  (`server/ui/src/credentials/SetCredentials.tsx:107-115`, `server/ui/src/layout/SiteLogo.tsx:21-28`).
- Set lettering on the public logo container so a failed image has readable alternative text. Give white fallback plates
  their own dark text (`#2A3455`). On exhaustion show the isolated site name on the surround. Do not change text
  inherited by the form (`server/ui/src/layout/PublicLayout.tsx:6-15`, `server/ui/src/layout/SiteLogo.tsx:31-47`).

For branded navigation allow at least 6 CSS pixels between focusable items and at scroll edges, including the theme
choices and sign-out. The current 2 pixel gap at a 16 pixel root is smaller than the 5 pixel focus extent
(`server/ui/src/layout/Navigation.tsx:79`, `server/ui/src/layout/Sidebar.tsx:38-49`,
`server/ui/src/layout/ThemeControl.tsx:18`). Include scroll padding so keyboard navigation reveals the whole outline.

Keep workspace background, surfaces, text, quiet text, primary and its text, links, accent, borders, field outlines,
status colours and editing indicators in their existing pairs. Each client-owned component brings its own opaque surface
and enough padding for focus, as the editing indicator does for its text (`server/ui/src/layout/EditingStatus.tsx:29`).
Never place a stock input, warning, error or muted label directly on the panel. Keep all sign-in, consent, warning and
error wording under client control.

In both modes ivory `#FFF7E3` on teal `#052C36` gives 13.85:1 and teal on gold `#F6CE80` gives 9.90:1. Gold on ivory
gives only 1.40:1, the light link blue on teal 1.82:1 and the light error red on teal 2.26:1. The stock sidebar ring on
ivory gives 1.72:1 (`server/ui/src/styles/tokens.css:20-33` and `:42-55`). Keeping the same panel in both modes avoids
the failing text and focus pairings. The dark card on teal is only 1.06:1 and its border 1.37:1 against teal
(`server/ui/src/styles/tokens.css:65-78`). The edge is decorative. Keep it stock and require the owner to see that
near-blend in the dark preview before accepting the layout.

### Illustrated extension

Introduce format 2 only with readers, validation and recovery support on every replica. Continue reading format 1. Keep
its fields and add these options.

| Choice                       | Behaviour                                                                                                                                                                                           |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `layout`                     | `centred` (default) or `split`. The latter puts art beside the form on wide screens and above it on narrow ones.                                                                                    |
| `headings`                   | `standard` (default) or `serif` using Baskerville, Georgia, then the system serif. Only display headings change.                                                                                    |
| `surface`                    | `plain` (default) or a client-drawn `paper` treatment confined to decorative areas. No texture behind instructions.                                                                                 |
| `sign_in`, `sign_in_compact` | Wide and narrow sign-in art. Each falls back to the large logo.                                                                                                                                     |
| `help`, `signed_out`         | Help covers recovery, its email confirmation and ordinary recovery errors at both widths. Farewell art applies only to explicit sign-out.                                                           |
| `welcome`                    | Off by default. When enabled, add a panel above application search, reuse compact sign-in art and show a client-written greeting or a plain heading of 1–64 scalar values, at most 256 UTF-8 bytes. |

Use installed serif faces first. Where Baskerville and Georgia are unavailable the result varies by platform. Bundling a
face such as Libre Baskerville would give more consistent metrics at the cost of a pinned dependency, font downloads,
licence review and notices, glyph coverage checks and tests for layout shifts. Defer it. Follow the existing local font
packaging rules if added (`server/ui/README.md:139-148`).

Cut separate ornament and panel texture uploads. Use the rosette only in the decorative margin of the built-in paper
option. Prepare edge fades, glows and any intentional crops in the art itself. Fit the complete export into its box.
This keeps the form clear of arbitrary overlays and avoids another set of image requests and crop controls.

For both modes, use a solid `#FFFFFF` illustration area with a `#D9DEEA` decorative rule for plain, or `#FFF7E3` with a
`#B58F47` rule and a client-drawn paper effect for paper. Keep the base behind the art solid and confine ornament to the
margins. The opaque crest keeps its own background. Transparent mascots reveal the chosen base. Keep banner text on an
adjacent opaque card surface.

A missing illustration follows the large logo fallback chain at logo size. Never stretch a small logo into a full panel.
Keep art decorative, non-interactive and in a bounded box outside the form. Collapse it first on short screens. Limit
the banner to the applications page. Any personalised greeting uses the signed-in session locally. There is no user
interpolation language, uploaded font, custom breakpoint, remote URL, alternate form, editable instruction, footer link,
per-application skin or additional set of dark images.

When enabled, email recovery is already linked at `/ui/recover` (`server/ui/src/router.tsx:246-250` and `:312`,
`server/ui/src/login/SignIn.tsx:300-306`). Keep its enablement and confirmation wording. Do not show help art on
unrelated errors or security warnings. Preserve all three signed-out reasons
(`server/ui/src/pages/RecoverPage.tsx:18-57`, `server/ui/src/pages/SignedOutPage.tsx:7-35`). Select farewell art only
after a confirmed sign-out. The anonymous state alone does not establish that the user chose to leave
(`server/ui/src/session/SessionGate.tsx:106-121`). Keep the application heading, focus target and search
(`server/ui/src/pages/ApplicationsPage.tsx:18-42`, `server/ui/src/layout/PageTitle.tsx:12-29`). OAuth2 also uses
`SignIn` (`server/ui/src/pages/AuthorisePage.tsx:136-154`). Choose the illustrated layout at the page boundary. Keep
authorisation, consent, reauthentication and credential steps on their standard layouts with the actual application,
account, scopes, warnings and actions intact.

### Validation and reset

Reject unknown fields, duplicate keys, unsupported formats and ill-typed or empty values. For the optional welcome
heading allow only Unicode letters, marks, decimal digits, ASCII spaces and the punctuation `.,!?'’&():-`. Require at
least one letter or digit, no surrounding spaces and the length limits above. Reject all bidi controls. No substitutions
or links. Ignore an invalid welcome heading in the client and use the packaged greeting.

The existing UTF-8 attribute checks ASCII controls, including tabs and line breaks
(`server/lib/src/valueset/utf8.rs:164-167`, `server/lib/src/value.rs:108-124` and `:2627-2647`). Leave it and the API
value unchanged. When displaying the name on any site strip only directional embeddings, overrides, isolates and their
terminators (U+202A–U+202E and U+2066–U+2069). Preserve LRM, RLM, Arabic letter mark and literal angle brackets. Fall
back to the packaged name if empty. Render names and headings as isolated, wrapping text nodes with automatic direction.
In a plain document title wrap the cleaned name with client-supplied first strong isolate and pop directional isolate.
Never treat these strings as HTML, Markdown or translation keys.

- Accept PNG for marks, and PNG or lossy WebP including alpha for illustrations. Cap each illustration at 1024 × 1024
  and 256 KiB. Cap all images together at 128 KiB in format 1 and 768 KiB in format 2. Cap stored records at 144 and 784
  KiB respectively. Apply per-image and total limits both before and after stripping metadata. Show remaining budgets.
- Check bytes, signature, dimensions and declared type before decoding. Require nonzero sides, bounded allocation,
  checked lengths and a full decode matching the declared dimensions. Decode one image at a time with bounded
  concurrency. Discard filenames. Reject any SVG, ICO, GIF, JPEG, animation or trailing data. Rasterise SVG artwork
  offline. Never copy a legacy domain or OAuth2 image into the new asset route.
- Accept static PNG in all legal bit depths for greyscale, indexed and truecolour, including alpha and Adam7
  interlacing. Check signature, chunk framing, type, lengths, CRCs and critical chunk order. Require one initial IHDR,
  PLTE where required, consecutive IDAT and a final empty IEND. Reject unknown critical chunks and any acTL, fcTL or
  fdAT. Preserve a valid tRNS where permitted so transparent indexed marks still work. Drop all other ancillary chunks,
  including pHYs, iCCP, tEXt and caBX, without decompressing their contents. Fully decode the stripped PNG before
  storing or hashing it. The stored form must already be stripped. Use the same stripped copy for the editor preview.
  Reuse the dimension, trailer and pixel checks (`server/lib/src/valueset/image/png.rs:62-96` and `:125-179`). Advise
  exporting in sRGB because profiles are removed. Both `server/lib/src/valueset/image/test_images/ok.png` and
  `server/ui/src/assets/logo-180.png` contain ancillary chunks. The latter is interlaced.
- In tier 2 allow only a [WebP container](https://developers.google.com/speed/webp/docs/riff_container) with one VP8
  image, or VP8X (alpha flag only), ALPH and VP8 in order. Verify RIFF and chunk sizes, padding, canvas and frame
  dimensions and exact end of file. The existing validator constructs a decoder and sets limits
  (`server/lib/src/valueset/image/mod.rs:181-204`). Budget new server work for the container checks, bounded pixel
  decode, malformed and animated fixtures and fuzz tests. Reuse the installed decoder (`server/lib/Cargo.toml:81-87`).

**Does the study fit?** A local size trial resized the four 1254 × 1254 masters to 1024 × 1024. The source PNGs contain
C2PA `caBX` chunks. Keep the originals outside Kanidm. Strip metadata when preparing WebP copies. These are rounded KiB
from FFmpeg's Lanczos PNG output and `cwebp` 1.6.0 with resize and metadata removal. Encoder settings affect the result.

| Export                 | Crest | Compact sign-in | Help | Farewell |
| ---------------------- | ----: | --------------: | ---: | -------: |
| PNG                    |  2190 |             904 |  815 |      790 |
| Lossless WebP          |  1615 |             605 |  531 |      521 |
| Lossy WebP, quality 90 |   346 |             175 |  133 |      159 |
| Lossy WebP, quality 80 |   236 |             139 |  105 |      126 |

At this size the study needs lossy WebP, with alpha for the three mascots. Quality 80 used about 606 KiB plus 35 KiB for
the three marks, or 641 of 768 KiB. The crest has about 20 KiB to spare. This establishes size only. Check fine lines,
legibility, background seams and transparency on actual 2× screens before promising tier 2.

Removing a field restores its fallback. **Reset branding** purges only `domain_ui_branding`. It restores the existing
domain presentation, packaged icons and layout. Leave the user's mode alone. Name and legacy image edits are independent
of the theme revision and can change fallbacks. Explain precedence before publish and reset.

## Replication and recovery

### What converges

The supplier groups the domain with metadata (`server/lib/src/repl/supplier.rs:328-337`). Refresh sends replicated
attributes and their change IDs. Incremental replication selects changes in the requested ranges. Each includes the
database value set or an absent value for a removal (`server/lib/src/repl/proto.rs:168-198` and `:346-379`). This
already carries image bytes. The consumer reloads domain information on metadata changes and refresh
(`server/lib/src/repl/consumer.rs:576-592` and `:932-943`). Publish the branding snapshot at that same commit boundary.

For an existing live entry the merge compares change IDs per attribute. The greater timestamp wins, with the server UUID
breaking ties. The ordinary value set keeps the newer state, including deletion, unless a type has special merge
behaviour (`server/lib/src/repl/cid.rs:7-12`, `server/lib/src/entry.rs:904-968`,
`server/lib/src/valueset/mod.rs:740-760`). Use that ordinary rule. A single transaction changing separate attributes
would still allow a logo from one administrator and colours from another after replication.

Suppose A and B both serve revision R. A publishes green while B is disconnected. A shows green and B still shows R. A
draft based on R is now stale on A. B can still accept blue based on R. If blue has the greater change ID, both
eventually show all of blue. A reset competes the same way. Clock skew can affect the winner. There is no quorum, field
merge or guaranteed read-after-write through a load balancer.

The default poll interval is 15 seconds (`proto/src/constants.rs:48-49`, `server/core/src/repl/config.rs:76-80`,
`server/core/src/repl/mod.rs:675`). Allow for polling and transfer on each hop, or the duration of a partition and
catch-up. There is no fixed deadline. A browser can see the new colours with a fallback logo and a missing tab icon if
its next request goes to a lagging server. See [loading a page](#loading-a-page).

Show **Published on this server** with the revision. Recheck on reopening Settings. A different revision may mean a
lagging replica or a competing edit. For a coordinated launch drain stale UI backends and compare the revision and asset
responses directly on each backend before returning it to the pool.

Per-server files would need distribution, permissions, separate backups and coordinated reloads. An object store or CDN
would reduce directory traffic but introduce credentials, a second availability and restore boundary, and retention of
orphaned uploads. Neither earns that cost for one small, rarely changed theme.

### Size and failure boundaries

The schema checks cardinality, syntax and value-specific validation. This check sets no general byte ceiling for an
entry or attribute (`server/lib/src/schema.rs:413-461`). The 256 KiB legacy image limit is specific to images. The
replication codec writes JSON and rejects incoming frames over 268435456 bytes (256 MiB), for the whole message
including other entries (`server/core/src/repl/codec.rs:108` and `:134-165`, `server/core/src/repl/mod.rs:955-958`).

A one-colour edit resends the whole record. Unrelated attribute changes need not resend it. Database binary values are
byte vectors (`server/lib/src/be/dbvalue.rs:820-825` and `:968`). A 784 KiB record can take about 3.1 MiB as a JSON byte
array, before other entries and framing. SQLite also replaces the full JSON row on every domain entry write, including
unrelated changes (`server/lib/src/be/idl_sqlite.rs:885-917`). A full refresh and every logical backup include it.
Backup collects entries and serialises the whole JSON document before optional gzip
(`server/lib/src/be/mod.rs:1066-1115`). Measure entry read cost, peak memory, refresh headroom, backup size and restore
time at the cap with a representative directory. Lower the cap if needed. Do not raise a shared frame limit for artwork.

The write transaction holds the single write ticket (`server/lib/src/server/mod.rs:289-290` and `:2220`). On
`reload_domain_info` compare the stored revision to the snapshot's before decoding. Reuse the immutable branding
snapshot when the bytes have the same digest, including a known unavailable result. Do this only within the same process
and domain. Do not cache fallback names, legacy images or other domain fields in it. Reload those as usual. A changed
revision, removal or cold start must build the corresponding state.

**Keep a broken theme local to presentation.** The domain travels in the metadata batch. Propagating a branding error
from `reload_domain_info` would abort unrelated updates, including credential changes and revocations
(`server/lib/src/repl/consumer.rs:576-592` and `:932-943`). `PrivateBinary` accepts opaque contents
(`server/lib/src/valueset/binary.rs:101-103`). A bad payload alone cannot trigger the schema conflict handling in
`server/lib/src/entry.rs:1105-1123`.

Validate new user writes strictly. Replicate, store, back up and restore the attribute as opaque bytes under the normal
schema and transport checks. In `reload_domain_info` build the presentation from the current bytes with the same bounded
validator. If oversized, undecodable, invalid or unknown, retain the bytes unchanged, log a redacted error and publish
**no branding** on this replica. Discard any previous theme and its asset map. Serve the ordinary site, omit `branding`
and return non-cacheable 404s for the rejected assets. Expose an unavailable state and reset option to authorised
editors. Never repair the entry automatically. A valid replacement or reset restores normal operation.

A theme content failure must never abort incremental replication, refresh, restore, startup or another domain change.
This fallback applies only within a structurally valid binary attribute. Preserve existing database, schema, domain and
transport error handling. Oversized replication frames remain a separate operational risk.

### Upgrade and rollback

Level 18 loads compiled schema locally (`server/lib/src/server/mod.rs:2716-2719`,
`server/lib/src/server/migrations.rs:1094-1104` and `:1248`). Use the next available pilot patch for the new attribute,
rights and format 1, then a distinct later patch for format 2 (11 and 12 if still available). Startup raises the local
patch and runs migration hooks (`server/lib/src/server/migrations.rs:206-229`,
`server/lib/src/server/mod.rs:3145-3157`). Seed no theme. Require the compiled reader and writer, installed attribute,
domain level 18 and at least the format's patch to publish. Format 2 builds continue reading format 1. A patch alone
cannot prove fleet readiness. Freeze format 1's accepted stored bytes and validation rules across builds. Any tightening
requires a new format and coordinated patch with a compatibility and migration plan for existing themes. Two readers
advertising the same format must agree on the same bytes.

**Two separate releases mean two coordinated upgrades.** Apply the procedure below for each. To take one outage, wait
for the second build and upgrade straight to it after testing the combined migration.

Both replication level bounds are 18 (`server/lib/src/constants/mod.rs:147-150`). Incremental data checks patch
equality, but development-tainted peers substitute `u32::MAX`. Refresh checks the level and development status, without
an equivalent patch comparison (`server/lib/src/repl/supplier.rs:346-353`, `server/lib/src/repl/consumer.rs:454-470` and
`:813-833`). **Do not replicate between these builds during upgrade.**

Follow the [pilot procedure](../../server_updates.md#114-pilot-patch-level-4). Pause traffic and replication, inventory
every peer including offline and API-only peers, and back each up with its exact build. Start all on the same new build
in isolation. Verify schema, patch and effective rights on each. Resume replication, verify convergence with the
existing site and test the public projection on every backend, then reopen traffic and publishing. Keep old peers
fenced, including from full refresh. Older clients can ignore the optional site field. A missing field on an older
server means legacy presentation only. Roll back binaries by restoring each matching pre-upgrade backup in isolation and
following the existing recovery steps. A theme reset cannot undo schema migration. Account for intervening directory
writes before any restore.

## HTTP API and access

Extend the existing actors. Keep the static index identical for every request. Document the following additions in
OpenAPI and validate the responses in `server/ui/src/api`.

| Operation                                    | Contract                                                                                                                                                                                                                                       |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /v1/site`                               | Add optional `branding` from the same committed snapshot as the existing five fields. Include format, revision, palette, presentation choices, welcome heading and occupied slots with content digests. No bytes. Omit when unset or unusable. |
| `GET /v1/site/branding/{digest}`             | Public. Return only an image whose SHA-256 digest is in the local validated theme, with exact PNG or WebP media type. Otherwise 404.                                                                                                           |
| `GET /v1/domain/_branding`                   | With search access, return the current revision, state (unset, ready or unavailable) and editable theme with media types and base64 bytes when ready. Never return invalid bytes. Use a fixed revision for unset.                              |
| `PUT /v1/domain/_branding`                   | Send `base_revision` and the complete theme, or null for the theme to reset. Return the resulting state and revision after commit.                                                                                                             |
| `DELETE /v1/domain/_attr/domain_ui_branding` | Existing generic purge with JSON null. An authorised unconditional reset for CLI recovery even if the editor cannot load.                                                                                                                      |

Cap the complete JSON request before buffering at 192 KiB on format 1 builds and 1100 KiB on format 2 builds. Bound
nesting, fields and base64 lengths. Enforce the smaller decoded limits for each format. Reject unsupported media with
415, oversized bodies with 413 and invalid fields with 400 and safe field errors. Require authentication (401) and
permission (403) before revealing current state. Keep administrative responses and errors non-cacheable.

Use the existing revision and 409 conflict pattern (`server/lib/src/idm/scim_outbound/admin/mod.rs:122-127`,
`server/core/src/https/v1_scim_outbound.rs:16-21`). A save resubmits every asset. Without the local check, changing a
colour in an old tab would silently undo another editor's new logo even on a single server. Compare the content revision
in the write transaction. On mismatch make no change and require reload. This covers edits already known to the writer.
It cannot detect an edit still on another replica. No new conditional HTTP headers or merge editor.

### JSON contract

The following examples use an illustrative theme revision and a one-pixel PNG for brevity. Revisions and image digests
are 64 lowercase hexadecimal characters, except for the literal revision `"unset"` when the attribute is absent. The
image digest covers the stored image bytes alone. Use padded standard base64 without whitespace on the admin API. Omit
absent options and slots. The only nullable values are the whole theme on reset and the admin response theme when no
editable value exists.

**Public GET.** Keep the fields read by `server/ui/src/api/site.ts:4-12`. Add `branding` only for a ready record.

```json
{
  "display_name": "Example",
  "has_image": false,
  "signup_enabled": false,
  "recovery_enabled": true,
  "email_login_enabled": false,
  "branding": {
    "revision": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "format": 1,
    "palette": { "panel": "#052C36", "lettering": "#FFF7E3", "accent": "#F6CE80" },
    "logo": "85eb037805891a937cf560160a2cce5a3924f07fbdd33a2dcb8dfc517318e0c4"
  }
}
```

**Admin GET and successful PUT response (200).** Return the authoritative result from the write transaction only after
commit. For `ready` the theme is complete.

```json
{
  "state": "ready",
  "revision": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "theme": {
    "format": 1,
    "palette": { "panel": "#052C36", "lettering": "#FFF7E3", "accent": "#F6CE80" },
    "logo": {
      "media_type": "image/png",
      "data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4dq4BAAUCAkUaJLwnAAAAAElFTkSuQmCC"
    }
  }
}
```

Absent and unusable entries respectively return these responses. The latter revision hashes the opaque stored bytes.

```json
{ "state": "unset", "revision": "unset", "theme": null }
```

```json
{
  "state": "unavailable",
  "revision": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
  "theme": null
}
```

**Admin PUT.** These requests publish a palette on an unset site and reset an existing theme, respectively.

```json
{
  "base_revision": "unset",
  "theme": {
    "format": 1,
    "palette": { "panel": "#052C36", "lettering": "#FFF7E3", "accent": "#F6CE80" }
  }
}
```

```json
{ "base_revision": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "theme": null }
```

Require both keys. Use the admin GET theme shape for a full replacement. Require `format` and at least one setting.
Every image field uses the same object on the admin API and a digest on the public API. Media types are `image/png` and,
for format 2 illustrations only, `image/webp`. Format 2 adds the layout, headings and surface strings, four illustration
fields and optional `welcome` object. Omit it to disable the banner, send `{}` for the standard greeting or
`{"heading":"Welcome"}` for custom text. Non-image options use the same shape publicly and privately.

**Errors.** Follow the existing single-key `OperationError` encoding (`proto/src/internal/error.rs:64-66`,
`server/ui/src/api/request.ts:53-75`). Add a typed `InvalidBranding` error for a field failure (400).

```json
{ "invalidbranding": { "field": "palette.accent", "reason": "contrast" } }
```

Report the first failing path relative to `theme` from a fixed list of known fields, or `theme` for a record error. Use
reason codes `invalid`, `unsupported`, `contrast`, `dimensions` or `size`. Localise messages in the client. Never echo
an unknown key or value. Use `"invalidvaluestate"` for malformed requests and `"invalidstate"` for a stale revision
(409). Keep the operation ID in the existing response header.

### Who can publish

Extend `idm_acp_domain_admin` for `domain_admins` with search, modify-present and modify-remove on the new attribute
only. Extend the protected domain list as well. Follow the idempotent migration helper which leaves a deleted profile
absent (`server/lib/src/server/migrations.rs:1383-1406`). Review customised receivers and targets before upgrade. An
operator can instead grant those same attribute rights on the live UUID to a narrower existing group. No new built-in
group is needed.

**Maintainer approval is required for this expansion of default rights**, including inherited rights for
`system_admins`. Give no new rights to `idm_admins`, OAuth2 managers or ordinary users. Any change to their defaults
requires a separate explicit maintainer decision. A branding delegate receives no right to change email login, the
domain name, existing images, OAuth2 settings or access profiles.

- Change `domain.view` to mean readable email login **or** readable branding. Check each card independently with
  `extAccessCheck`, even for an unset value. Use `canChange` for publishing and `canSee` plus `canRemove` for the reset
  control (`server/ui/src/api/entry.ts:151-156`). Keep the unlock flow. A read-only session may preview what it can
  read.
- In the read actor validate identity and search the live domain as the caller. Check access before expensive work. In
  the final write transaction validate identity at the current time, scope, delegation, target, search and requested
  modify permissions before checking the revision. Submit a caller-bound modify event for the exact live UUID and class.
  Replacement requires present and remove. A purge requests remove alone, subject to normal target and visibility checks
  (`server/lib/src/server/access/mod.rs:603-618` and `:698-726`). Never use system authority.
- Extend the domain plugin's ordinary and batch pre-modify paths (`server/lib/src/plugins/domain.rs:40-104`). Compare
  old and new values. Preserve the change ID on identical content. For a changed, present value require the supported
  patch, format and full validation, rejecting the entire local change on error. Leave unchanged opaque values alone
  even if unreadable. Generic string and SCIM sets already reject private binary. Authorised removal through any path
  has reset semantics, including an empty generic PUT. The revision check protects editor saves only. Document that
  granting remove grants unconditional reset. No new modify event field.
- The generic DELETE fixes the domain target and routes an empty value list to the authenticated purge actor
  (`server/core/src/https/v1.rs:2700-2718` and `:435-450`, `server/core/src/actors/v1_write.rs:968-1017`). Keep reset
  independent of the ability to decode the previous theme.
- Follow the general role policy. `WriteReplica` and `ReadOnlyReplica` serve the UI. `WriteReplicaNoUI` still mounts the
  API (`server/core/src/https/mod.rs:200-219`). Today even `ReadOnlyReplica` accepts authorised settings changes
  (`book/src/developers/designs/web_client_api.md:1372-1374`). Keep identity read-only scope enforced everywhere. Any
  general role restriction belongs in a separate change covering every mutation path.

### Loading a page

Login, signup, recovery and the authorisation transaction wait for site information today
(`server/ui/src/pages/LoginPage.tsx:19-31`, `server/ui/src/pages/SignupPage.tsx:19-27`,
`server/ui/src/pages/RecoverPage.tsx:18-26`, `server/ui/src/pages/AuthorisePage.tsx:57-65`). Other entry points can
render immediately, including the signed-in shell and errors (`server/ui/src/session/SessionGate.tsx:106-138`,
`server/ui/src/router.tsx:48-57` and `:302-315`), revocation, signup verification, external login failure and credential
editing (`server/ui/src/pages/RevokePage.tsx:14-24`, `server/ui/src/pages/VerifySignupPage.tsx:18-32`,
`server/ui/src/pages/ExternalFailedPage.tsx:14-26`, `server/ui/src/credentials/SetCredentials.tsx:49-57`).

1. Keep link-token removal first and apply the user's mode before React. Put one initial site check inside
   `QueryClientProvider` above `RouterProvider` (`server/ui/src/main.tsx:1-31`). Until a route takes the link token,
   clear it on `pagehide` as well as on departure from the link path. Preserve the existing cleanup after handoff
   (`server/ui/src/account/linkToken.ts:8-31`, `server/ui/src/account/useLinkToken.ts:9-18`). Replace page-level site
   waits with this check. Use the same `siteQuery` and a neutral delayed status without `PublicLayout` or logos
   (`server/ui/src/layout/Loading.tsx:14-23`). This changes initial loading even on sites without branding and can delay
   the first session or link request. Limit this initial check to one attempt under the existing 15 second request
   timeout, without the usual retry (`server/ui/src/api/request.ts:48` and `:123-142`,
   `server/ui/src/session/queries.ts:142-146`). Never wait for images or repeat the gate on refetch.

   On success parse branding separately. Absent, malformed or unknown branding uses the ordinary site name, image and
   packaged colours while retaining all valid feature flags. On site failure proceed with packaged name, logo, colours
   and icons. Preserve the current unknown-feature behaviour. Login defaults to username and hides account links
   (`server/ui/src/login/SignIn.tsx:241-243` and `:295-310`). Direct signup and recovery still let the server decide.
   Never infer session state from site data. Apply the chosen presentation, including fallback, before mounting the
   router. Read it consistently through `useSite` even if a later feature check succeeds mid-flow.
2. Use fixed layout classes. From the bundled script use `document.documentElement.style.setProperty` for three fixed,
   branding-specific property names and validated hex values only. Set them on the preview container for drafts. Remove
   them on reset or fallback. Use a fixed class to activate all mappings together. Use
   [individual style properties](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/style-src)
   without setting a style attribute string, `cssText`, inline style or script elements, generated CSS or policy
   exceptions. Keep packaged styles on failure. Test the built client under its real policy.
3. Construct same-origin image paths locally from exact lowercase hex digests. Reserve image space, request only the
   applicable art and follow the logo fallback chain on failure. Use the legacy `/v1/site/image` only in its existing
   image context when `has_image` is true. Bound retries to one attempt per distinct source. Point the icon and touch
   links at the selected PNG, updating the favicon MIME type too. Restore packaged links on error or reset. Browser and
   installed home-screen icon caches can lag. Do not add a service worker or a PWA manifest. If a manifest returns
   later, derive its icons from the same snapshot and keep its scope, identity and start address fixed.
4. Keep `/v1/site` non-cacheable. For successful digest reads only use `private, max-age=3600, immutable`, a strong ETag
   from the bytes, `nosniff` and a restrictive image CSP (`default-src 'none'`, sandbox and no frame ancestors). Check
   local membership before a 304. Keep misses non-cacheable. Mount the image route outside the middleware that
   overwrites cache headers, retaining the origin and security layers. Extend the debug JSON check narrowly for this
   image path (`server/core/src/https/middleware/mod.rs:33-53`). No change to legacy image caching.
5. If A advertises an image B lacks, B must never substitute its own bytes under A's digest. Fall back for this view and
   refresh at the next page boundary. A reset removes references immediately on the writer. Cached or previously
   downloaded public bytes cannot be recalled. The one-hour private cache allows reuse after reset until expiry.
   No-store would cost another download per visit and still could not revoke saved copies. No extra affinity is needed
   for branding. Preserve the [affinity required for login](web_client_api.md#in-progress-login-cookie) and
   authorisation.
6. The site query currently has infinite stale time, and the username step can refetch it
   (`server/ui/src/session/queries.ts:20-24`, `server/ui/src/login/SignIn.tsx:240-253`). Pin presentation during an
   active flow while continuing to refresh feature flags. Revalidate on a new flow, return to the applications page and
   after publish or reset. Do not replace the form, lose focus or clear entered values on a background refresh.

## Editing and recovering a theme

Keep the email setting where it is. Add a Branding card with **Preview**, **Edit**, **Publish** and **Reset branding**
as permitted. Show loading, denied, unsupported and unavailable states separately. Say prominently that all published
words and pictures are public, even the applications artwork.

- Pair three colour pickers with labelled hex inputs, live contrast ratios and field errors. Show the site name, an
  upload and remove control per slot, accepted file types, dimensions and budget. Tier 2 adds layout, headings,
  illustration surface and an optional one-line welcome heading.
- Keep drafts in memory. Use inert components and synthetic content to preview both widths and modes. Limit local
  previews to checked, bounded raster data URLs in image elements. No live login, external requests or public draft.
- Show the complete result, fallback changes and real origin before publishing. Confirm reset with the logo that will
  return. Keep a draft on validation errors. On expired elevation require reauthentication and fresh access. Clear
  drafts on logout, account change or lost access. On a lost response report the outcome as unknown and read back before
  another save. Never retry automatically.
- Ship `kanidm system domain branding reset` first, using the existing unconditional purge. Warn that it removes the
  current theme even if it has changed. To revert to a particular design, save the ready theme from the authenticated
  GET and submit it with the destination's current revision through PUT. Validate every import like an edit. Verify the
  resulting revision on each replica. No server-side drafts or history. Defer dedicated UI and CLI import/export
  controls until tier 2, when the multi-image set makes manual recovery more expensive.

## Security review and verification

A compromised publisher can still impersonate an organisation in a picture or put misleading words in a name. Treat
publishing as control of a public identity surface. Encourage operators to review the export and preview together. Never
use artwork as evidence of who is asking for credentials. Leave the browser in control of the origin. Keep application
identity, consent details, warnings, keyboard focus and every action visible and outside administrative control.

| Actor or failure                      | Required proof                                                                                                                                                                                                                                                           |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Malicious publisher or imported file  | Reject any SVG, wrong MIME, animation, WebP metadata, trailers, corrupt or oversized compressed input, huge dimensions, duplicate keys, disallowed text, bidi controls, CSS expressions and low contrast. No partial save or additional network request.                 |
| Hostile site or stale session         | Reject cross-origin cookie writes, expired elevation, revoked delegation, read-only scope, wrong target, replacement without both grants and purge without remove permission. Compare the entry, change ID and public snapshot before and after denial.                  |
| Misleading artwork or hidden controls | Test fake buttons in art, long site names, narrow and short screens, keyboard, zoom, forced colours, both themes and every error state. Art cannot overlap, take focus, receive clicks or replace trusted instructions. Framing remains blocked.                         |
| Anonymous reader or excessive traffic | Requests expose only the documented public projection and currently published assets. No filenames, user data, private settings, revision history, previews, redirects or arbitrary object lookup. Decode on write and snapshot construction only, never per public GET. |
| Stale replica or failed commit        | Alternate backends between metadata and image requests. Check misses, conditional requests, fallback, reset, rollback and recovery. A failed transaction cannot publish cached data or a success event.                                                                  |

Use the existing structured security and administration tracing (`security_info!` and `admin_info!`), correlated with
the HTTP operation ID. The modify and batch paths log the initiator, and the purge actor has the operation span
(`server/lib/src/server/modify.rs:37-39`, `server/lib/src/server/batch_modify.rs:37-39`,
`server/core/src/actors/v1_write.rs:968-980`). `AuditEvent` currently covers only authentication denial
(`server/lib/src/idm/audit.rs:23-32`). No new audit channel is required.

`DomainInfo` derives `Debug` and is logged before and after changes (`server/lib/src/server/mod.rs:90-106`, `:2997` and
`:3008`). Give its branding snapshot a redacted `Debug` implementation that prints only state, revision and byte counts.
Test both the snapshot and the enclosing domain output with distinctive synthetic text and images.

Record time, effective caller and actor, target, replica, action, old and new revisions, byte counts and outcome.
Include generic and batch resets. Record changed attributes at the mutation boundary and correlate them with the outer
transaction result. Only report success after commit. The existing modify success log precedes commit
(`server/lib/src/server/modify.rs:322-328`, `server/core/src/actors/v1_write.rs:1014-1017`). Record denial and
validation categories without input. Log unusable snapshots once per affected revision per process, without blaming the
consumer for a human edit. Verify redaction even at trace level. Modification lists and metadata are traced
(`server/lib/src/server/modify.rs:79-80`, `server/lib/src/repl/supplier.rs:339-341`). Exclude bodies, bytes, filenames,
free text, credentials and tokens. Keep the
[maintainer's security review](https://github.com/andrewreid/kanidm/blob/master/CONTRIBUTING.md#verification-and-review)
separate from implementation, with negative, audit, upgrade and restore evidence for each sensitive change.

## Delivery

Review steps 1–5 separately on one integration branch, `integration/ui-branding`. Only the completed set may enter the
pilot release branch. Build intermediate commits solely for isolated tests. Steps 1–5 share a patch, so replication
cannot distinguish them. An earlier peer could accept the bytes without displaying a theme or reporting an error. Apply
the same release rule to the illustrated extension.

1. **Schema and migration.** Follow the email-login patch 9 model in `ea9d39028cf413c07d36e835da898b52a97b13f1`. On the
   integration branch raise the target patch to 11 if available. Register the optional attribute, extend the protected
   list, migrate the approved rights and add the patch entry to [Server updates](../../server_updates.md) in this step.
   Level 18 loads the compiled schema. The patch gate runs the access migration at startup. Step 2 checks the minimum
   patch for the requested format on each publish. Test a fresh domain, upgrade from patch 10 and earlier, repeated
   startup, deleted or customised profiles, inherited and delegated permissions and no default theme. Exercise
   mixed-build isolation and rollback on disposable copies.
2. **Storage and validation.** Add format 1, domain plugin checks for the installed schema, level and patch on publish,
   snapshot fallback and tracing. Assert `serde_with::Bytes` gives CBOR byte strings and the maximum image set fits the
   record cap. Pin stored fixtures and their digests. Check unchanged-revision reuse, redacted debug output, PNG
   metadata removal before hashing, interlace, indexed transparency, greyscale, malformed chunks, APNG and trailers.
   Unit-test limits and both contrast inequalities at and around the threshold. Use `#[qs_pair_test]`
   (`server/lib/src/repl/tests.rs:2064-2079`) for refresh, incremental updates, concurrent replaces, equal timestamps,
   reset racing publish and unrelated domain writes in both orders. Compare bytes and rendered state after convergence.
   Inject malformed, oversized and unknown-format opaque payloads alongside a credential change and revocation. Prove
   both updates arrive, the original bytes survive, no theme or stale assets are served and reset works. Repeat across
   refresh, restart and backup/restore with no prior snapshot. Test failed commits separately
   (`server/lib/src/server/atomicity_tests.rs:90-105`, `server/lib/src/be/mod.rs:2816`).
3. **HTTP API and CLI.** Add actors, routes, typed client, OpenAPI, discovery and CLI reset. Amend the
   [web client contract](web_client_api.md) in this step for the optional site field, digest-only caching exception,
   settings operations and error shapes (`book/src/developers/designs/web_client_api.md:211-230`, `:319` and
   `:1184-1192`). Share JSON fixtures with step 4. Extend `server/testkit/tests/testkit/session.rs:582-644`,
   `administration.rs:1206-1273` and `https_middleware.rs:97-162` in that directory. Test delegated access, stale
   revisions, generic and batch purge, read-only identity versus replica role, logs, headers, public responses and API
   export and reimport. The HTTP fixture starts one server (`server/testkit/src/lib.rs:80-148`). Use the library pair
   for automated convergence tests. Record a separate manual rehearsal of two real processes behind a load balancer.
4. **Client consumption.** Draw each affected screen and its loading and failure states on the Design canvas. Obtain the
   owner's approval of each screen before writing its UI code. Include both modes, phone and desktop, the stock button
   and the dark card edge against teal. Keep the canvas matched to the app as it changes. Add site parsing, the shared
   first-load check, scoped palette, 6 pixel focus clearance, marks and fallbacks. Use Vitest and Playwright. Check
   hover, busy sign-out and focus near the contrast boundary in the sidebar and phone menu. Test skip-link focus,
   unchanged profile initials, the credential editor plate, failed logo text, isolated names with mixed direction and
   literal angle brackets. On direct visits to every route above, mock slow, failed and malformed site responses,
   unknown formats and stale image 404s. Verify first paint, pagehide during the wait, legacy and packaged plates,
   keyboard, screen readers, forced colours and real CSP. Exercise login, recovery, consent and elevation with and
   without branding.
5. **Settings and operator guide.** Draw Settings, editor, previews and publish and reset confirmations on the Design
   canvas and obtain the owner's approval for each before coding it. Keep the canvas and shipped screens in sync. Extend
   `server/ui/e2e/kanidmd/settings.spec.ts:16-46` with allowed, delegated, denied and expired edits, preview, stale
   saves and reset. Document public exposure, limits, precedence, backup, rollout and CLI recovery in
   [Customising](../../customising.md). Rehearse recovery without the browser.
6. **Illustrated option.** Repeat migration, storage, API, client and editor reviews for the second patch. Test format
   gates, retention of format 1, WebP checks, aggregate budgets, import/export controls, recovery confirmation, explicit
   sign-out and welcome panel with synthetic assets. Check representative exports separately before release.

For implementation, start with `cargo fmt --all -- --check` and focused `cargo test --locked` runs for the library, core
and testkit, then `cargo build --locked --workspace` and applicable CI. Use `make build/web-client` and the
[client checks](https://github.com/andrewreid/kanidm/blob/f9912fc6f95647f84ee379d0e34e0953dcb063f5/server/ui/README.md#checks)
including `pnpm test:browser` and `pnpm test:kanidmd` in both UI roles. Check the book with `make doc/format`.

## Decisions for the owner

1. **Release timing.** Ship essentials first. Adding illustrations later costs a second coordinated pause and upgrade.
   Waiting and shipping both in one upgrade delays the essentials for WebP and layout review.
2. **Rights.** Approve the narrow addition for domain administrators. No default grant avoids an access migration but
   requires operators to delegate the attribute before use. A new publishing group adds membership, management and
   migration policy. Keep `idm_admins` unchanged.
3. **Existing image.** Prefer an uploaded branding logo, then the domain image, then the packaged logo. Ignoring the
   domain image would isolate branding completely but remove an existing logo on a colour-only publish.
4. **Keep the stock card and sign-in button?** Yes. Use one surround palette in both modes. The light primary stays blue
   and the dark primary stays pale. To brand the button, add two validated fill and text pairs, one per mode, four extra
   inputs. Test text at 4.5:1, the button boundary against the card at 3:1, and hover, busy and focus states in both
   previews. Gold against white is only 1.49:1. Use teal with ivory text on white and gold with teal text on the dark
   card, or add a contrasting border for gold on white. Even this option keeps the card. Matching the prototype's gold
   button directly on teal requires a separate accessible form treatment for every sign-in step, including labels,
   fields, errors and links.
5. **Artwork.** Reject all SVG and use small PNG marks and raster illustrations within 768 KiB. Supporting SVG would
   require a separate sanitisation or rasterisation boundary. Larger masters increase directory and backup cost.
6. **Layout.** Keep centred and one responsive split, with built-in paper and system serif options. Booklet needs custom
   crops and reflow. A bundled font adds downloads, notices and browser checks.
