# UI branding

This is the agreed design for the `andrewreid/kanidm` downstream fork. It extends the
[web client and HTTP API](web_client_api.md). [Customising](../../customising.md#branding-the-web-client) explains the
settings to operators.

Source references are relative to the repository root at `f9912fc6f95647f84ee379d0e34e0953dcb063f5` on the 1.14 pilot
line unless marked upstream. The workspace says `1.13.0-dev` (`Cargo.toml:2`). That build targets domain level 18, patch
10 (`server/lib/src/constants/mod.rs:98-115`).

## What ships

A domain administrator can open **Settings → Branding**, preview the site at phone and desktop widths and publish one
complete theme. Anyone can see the published design before signing in. Sites without branding keep their appearance
after loading. All sites get a neutral initial loading screen and isolation of the site name in text.

Ship both layouts in one release at one pilot patch level. Operators pause traffic and replication once to upgrade every
replica. The release includes three colours, three optional PNG marks, centred sign-in by default and one responsive
split with optional illustrations and built-in paper. The welcome card on Applications is off by default. The release
waits for the image, layout and replication checks for the complete theme.

**What administrators can change.** The same three colours apply to the sidebar and sign-in surround in both modes. For
example, a teal panel can carry ivory lettering and a solid gold selection with teal text. A site can use its own logo
above the centred card, a small sidebar mark and one icon for the tab and home screen. In the split layout a crest can
sit beside the username card on a wide screen and a compact illustration above it on a phone.

**What Kanidm controls.** Keep the standard headings, form, instructions, links and primary button. There is no button
colour setting or separate dark palette. The light card stays white, its button blue (`#2A3455`) and the workspace cool
grey (`#F4F6FA`). Dark mode keeps its own card, primary and workspace colours. The form and its links never sit directly
on the branded background (`server/ui/src/login/SignIn.tsx:118-123`, `server/ui/src/components/Card.tsx:4-5`,
`server/ui/src/components/ui/button.tsx:8-16`, `server/ui/src/styles/tokens.css:8-23` and `:65-74`).

Keep the page structure in the client. Custom CSS could hide warnings or disguise actions. HTML templates could add
inputs and destinations. A booklet layout would need its own artwork, cropping and reflow for long forms, zoom and
on-screen keyboards. Use the design study's 54/46 split and 830 CSS pixel stacking point as references. Let the client
choose the breakpoint. Use synthetic examples in tests and the book. No family artwork, prototype code or default family
theme ships.

## What the fork does today

### Settings and access

1. Navigation offers `/ui/settings` when `domain.view` or `domain.create` is true
   (`server/ui/src/entry/queries.ts:81-82`). The page checks visibility of `domain_allow_email_login`, the only setting,
   and uses the session and effective access for editing. It invalidates the site query even if the result is uncertain
   (`server/ui/src/layout/Navigation.tsx:71-76`, `server/ui/src/pages/SettingsPage.tsx:17-56`).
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

The [existing CLI](../../customising.md) (`tools/cli/src/cli/domain/mod.rs:38`) sets the name with
`PUT /v1/domain/_attr/domain_display_name`. The handler fixes the target and the write actor replaces the value as the
caller (`libs/client/src/lib.rs:2022-2032`, `server/core/src/https/v1.rs:2668-2687`,
`server/core/src/actors/v1_write.rs:1112-1134` and `:49-93`). The fallback is `Kanidm <domain name>`. This name also
supplies the WebAuthn relying party name at start-up and the issuer in credential updates
(`server/lib/src/server/mod.rs:3173-3187`, `server/lib/src/idm/server.rs:184-190` and `:218-219`,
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
`PrivateBinary` syntax, replication enabled, no index, no uniqueness and no external sync writes. Store the format
number and typed record as a CBOR pair, with images as byte strings. Use the fork's encoding pattern
(`server/lib/src/idm/scim_outbound/storage/mod.rs:66-70`). Its decoder reads the whole pair before checking the version
(`:81-86`). For branding, check the size limit first, then read the version before decoding the record. Stop at an
unknown version so a newer record need not fit the version 1 type. Distinguish unknown versions from malformed data in
redacted logs. Both give editors the same unavailable state.

Fix field order, normalise colours, omit unset options consistently and test byte-for-byte round trips. Derive the
revision from SHA-256 of the stored bytes. It identifies content, never ordering or authority.

Use `serde_with::Bytes` on every image byte vector in the storage type. It uses Serde's byte serializer, producing a
definite-length CBOR byte string (major type 2). The generic envelope alone would encode an ordinary `Vec<u8>` as an
array of integers (major type 4). For evenly distributed bytes, 768 KiB would take about 1464 KiB before record
overhead. Both `serde_with` and `serde_cbor_2` are already direct dependencies under their workspace names
(`server/lib/Cargo.toml:57` and `:79`, `Cargo.toml:271-275`, `Cargo.lock:6536-6537` and `:6611-6612`). No separate
`serde_bytes` dependency is needed. Require a byte-for-byte match on re-encoding a stored record so that alternate
encodings cannot acquire a second revision.

`PrivateBinary` keeps the payload out of generic SCIM responses and refuses ordinary string and SCIM value writes
(`server/lib/src/valueset/binary.rs:97-115`, `server/lib/src/server/mod.rs:955`,
`server/lib/src/server/scim.rs:512-514`). It provides neither encryption nor content validation. Use the existing domain
plugin for writes. Share the checked, immutable presentation through the domain snapshot. Do no image decoding on a
public read.

### Theme fields

Use a single stored format, version 1, for both layouts. The version identifies the encoding and validation rules for
future readers. Adding or removing illustrations is an ordinary edit. The marks, palette and
[layout and illustration fields](#layout-and-illustrations) are optional.

| Field          | Accepted value                                            | If omitted                                       |
| -------------- | --------------------------------------------------------- | ------------------------------------------------ |
| `palette`      | One complete triple of `panel`, `lettering` and `accent`  | Existing colours for each mode                   |
| `logo`         | Static PNG, at most 512 × 512 and 64 KiB                  | Current domain image, then packaged logo         |
| `sidebar_mark` | Square static PNG, 32–256 pixels per side, at most 32 KiB | Same fallback chain starting with the large logo |
| `icon`         | One 180 × 180 static PNG, at most 32 KiB                  | Bundled tab and touch icons                      |

Use the branding logo first, then the current domain image, then the packaged logo. A colour-only theme therefore keeps
an existing site image. Show a new large logo up to 112 CSS pixels high without a white plate. Show a supplied square
mark at 32–64 CSS pixels. Preview each on the actual background and preserve the site name even if the art blends in.
Put both legacy and packaged fallbacks on a white plate on branded surfaces. Keep existing logo placement on
unconfigured sites. The browser scales the touch icon for the tab. Preview it at 16 and 32 pixels. Defer a separate
favicon upload.

**Site name.** Reuse `display_name` through `useSite` for login, sidebar and page titles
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

Apply this mapping only when a palette is set, and only to navigation and the public surround. On a phone keep the top
bar and menu button stock. Apply the sidebar colours inside the opened menu (`server/ui/src/layout/AppLayout.tsx:32-38`
and `:88-124`). With an image-only theme, keep stock colours and use the existing hero foreground for logo text.

| Existing properties or state                                                                     | Branded rendering                                                                                                                                                         |
| ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--sidebar`, `--hero`, `--sidebar-item-hover`                                                    | Solid panel. Hover adds an underline or an inset current-colour stroke for an icon. Preserve the selected background on hover.                                            |
| `--sidebar-foreground`, `--sidebar-item`, `--sidebar-muted`, `--hero-foreground`, `--hero-muted` | Lettering, including quiet text, icons and disabled items. Keep focus on the pending sign-out button and show a translated “Signing out…” label at full contrast.         |
| `--sidebar-item-current`, `--sidebar-item-current-foreground`                                    | Solid accent fill and panel-coloured text for current and pressed items. Keep a shape or weight cue. Underline accent links on the panel.                                 |
| `--sidebar-ring` and focus on the surround                                                       | Use a 3 CSS pixel lettering outline around a 2 CSS pixel panel band. Reserve solid panel space around each target. Never clip the outline. Respect forced system colours. |
| `--hero-line`                                                                                    | Same as panel. Omit the rosette on branded text surfaces. Keep decoration in the separate illustration area.                                                              |
| Illustration panel and rule                                                                      | The chosen illustration surface sets both colours as a fixed pair.                                                                                                        |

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
(`server/ui/src/styles/tokens.css:65-78`). The edge is decorative. Keep it stock and show the low contrast in the dark
preview.

### Layout and illustrations

| Field                        | Behaviour                                                                                                                                           |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `layout`                     | `centred` (default) or `split`. Only the ordinary sign-in username step can use the split.                                                          |
| `surface`                    | `plain` (default) or built-in `paper` in decorative areas.                                                                                          |
| `sign_in`, `sign_in_compact` | In the split layout, put wide art beside the username card or compact art above it on narrow screens.                                               |
| `help`                       | Recovery request, confirmation that the email was requested and ordinary recovery form errors only.                                                 |
| `signed_out`                 | Farewell art after confirmed, explicit sign-out only.                                                                                               |
| `welcome`                    | Off by default. A plain card above application search with a standard greeting or a heading of 1–64 Unicode scalar values, at most 256 UTF-8 bytes. |

Use standard headings throughout. Both layouts work with the existing typeface. A system serif would change text widths
and wrapping across platforms and require another setting and set of previews.

#### When to show the split

Only the username step of `/ui/login` can show the split. In the centred layout keep the large logo above the card. In
the split layout show the selected illustration in place of the large logo. Never show both.

If the illustration is absent or fails, remove its surface, decoration and rule. Fill that space with the same `panel`
colour as the sign-in surround, or the stock hero background without a palette. Show the large logo there at its normal
size, following the [usual order and plate rules](#theme-fields). Use the
[public logo text colours](#one-palette-in-both-modes) for failed images and the site name. The example ivory lettering
would disappear against the paper surface.

Centre method selection, password, codes, security keys, blocked and leaving messages and all sign-in errors under the
large logo (the shield in the study). Keep OAuth2 sign-in, consent and public error pages centred under that logo
throughout. Leave reauthentication and security warnings in their standard layouts. Preserve the actual application,
account, scopes, warnings and actions.

The username and password are steps on the same page. Today `LoginPage` wraps `SignIn` in `PublicLayout`, and `SignIn`
owns the login flow and selects the form (`server/ui/src/pages/LoginPage.tsx:22-38`,
`server/ui/src/login/SignIn.tsx:48-94` and `:165-188`). OAuth2 uses `SignIn` inside its own layout
(`server/ui/src/pages/AuthorisePage.tsx:57-69` and `:136-154`).

Let `LoginPage` alone supply a render function that wraps the content in `PublicLayout`. Have `SignIn` pass it the
layout choice and content on every return path, including the early returns for blocked and leaving. Keep the card in a
stable position in the component tree. Change the grid class and decoration with the step, without remounting the flow
or keying the form by layout.

- On an idle username step use the split if the theme selects it and there is neither a `state.failure` nor a
  missing-input error. Make the latter flag, currently local to `UsernameForm`, available to `SignIn`. Centre the form
  on either error, even when the server returns to the username step.
- Remember the layout before submission clears either error. While `state.waitingFor` is set **and the username form is
  still showing**, keep that layout. A first attempt can stay split. A retry after an error stays centred
  (`server/ui/src/login/SignIn.tsx:237-271`, `server/ui/src/login/LoginFlow.ts:309-337` and `:345-354`). Centre the next
  step immediately. A key prompt can begin while the same operation is still in progress
  (`server/ui/src/login/LoginFlow.ts:190-204` and `:422-446`).
- Keep the username, focus, selection and error announcements intact. A missing value gets focus in the submit handler,
  while a server failure focuses and selects the field in an effect (`server/ui/src/login/SignIn.tsx:245-263` and
  `:317-320`). If the layout changes around the same field, check its position after the new layout is in place. Scroll
  the field and its error into view without animation if needed. Keep the input visible if both cannot fit.
- Preserve browser Back. Switching steps adds no history entry. Changing user or restoring a cached login page resets
  the flow to the username step (`server/ui/src/login/useLogin.ts:5-27`, `server/ui/src/login/SignIn.tsx:57-61`,
  `server/ui/src/login/LoginFlow.ts:170-179` and `:274-286`). Clear any local missing-input error and pending layout
  choice on reset. If sign-in is still needed, show the clean username step in the chosen layout.

#### Other illustrated screens

Help and farewell art work with either sign-in layout. Keep these pages centred. Place the illustration in a bounded box
between the existing large logo and the card (`server/ui/src/layout/PublicLayout.tsx:6-15`). Omit the box if the art is
absent or fails. Never repeat the logo.

When enabled, email recovery is already linked at `/ui/recover` (`server/ui/src/router.tsx:246-250` and `:312`,
`server/ui/src/login/SignIn.tsx:300-306`). Keep its enablement and confirmation wording
(`server/ui/src/pages/RecoverPage.tsx:18-57`). Keep help art off general errors and security warnings. Preserve all
three signed-out reasons (`server/ui/src/pages/SignedOutPage.tsx:7-35`). An anonymous session alone does not establish
that the user chose to leave (`server/ui/src/session/SessionGate.tsx:106-121`).

On Applications, the page heading and search share a row. Search appears only when there are applications. Navigation
focuses the heading after the first page (`server/ui/src/pages/ApplicationsPage.tsx:29-55`,
`server/ui/src/layout/PageTitle.tsx:11-25` and `:37-44`). Keep the current row when welcome is off. When enabled, show
the Applications `h1` first, then the plain welcome card with an `h2`, then search. Use that order on screen and in the
document so readers continuing from the focused heading encounter the greeting. Keep the card when the list is empty and
search is absent. Use the stock card surface and text in each mode, without paper or a coloured banner. Show the compact
sign-in art beside the greeting only if it loads. Any personalisation uses the signed-in session locally. There is no
user interpolation language.

#### Drawing the art

Apply the illustration surface only when showing the art. In both modes use a solid `#FFFFFF` area with a `#D9DEEA`
decorative rule for plain, or `#FFF7E3` with a `#B58F47` rule for paper. Confine the client-drawn paper effect and
rosette to decorative margins. Keep the base behind the art solid. An opaque crest keeps its own background. Transparent
mascots reveal the chosen base. Never put texture behind text or controls.

Prepare fades, glows and intentional crops in the art itself. Fit the complete export into a bounded box outside the
form. Keep it decorative and non-interactive. Collapse it first on short screens. Never stretch a small logo into a full
panel. Do not accept uploaded textures, ornaments, fonts, custom breakpoints, remote URLs, alternate forms, editable
instructions, footer links, per-application skins or a second set of dark images.

### Validation and reset

Reject unknown fields, duplicate keys, unsupported formats and ill-typed or empty values. The one exception is
`"welcome": {}`, which selects the standard greeting. For the optional welcome heading allow only Unicode letters,
marks, decimal digits, ASCII spaces and the punctuation `.,!?'’&():-`. Require at least one letter or digit, no
surrounding spaces and the length limits above. Reject all bidi controls. No substitutions or links. Ignore an invalid
welcome heading in the client and use the packaged greeting. Version 1 uses Unicode 16.0 and rejects default-ignorable
code points.

The existing UTF-8 attribute checks ASCII controls, including tabs and line breaks
(`server/lib/src/valueset/utf8.rs:164-167`, `server/lib/src/value.rs:108-124` and `:2627-2647`). Leave it and the API
value unchanged. When displaying the name on any site strip only directional embeddings, overrides, isolates and their
terminators (U+202A–U+202E and U+2066–U+2069). Preserve LRM, RLM, Arabic letter mark and literal angle brackets. Fall
back to the packaged name if empty. Render names and headings as isolated, wrapping text nodes with automatic direction.
In a plain document title wrap the cleaned name with client-supplied first strong isolate and pop directional isolate.
Never treat these strings as HTML, Markdown or translation keys.

- Accept PNG for marks, and PNG or lossy WebP including alpha for illustrations. Cap each illustration at 1024 × 1024
  and 256 KiB. Cap all seven images together at 768 KiB and the complete stored record at 784 KiB. Apply per-image and
  total limits both before and after stripping metadata. Show remaining budgets.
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
- For WebP accept only a [WebP container](https://developers.google.com/speed/webp/docs/riff_container) with one VP8
  image, or VP8X (alpha flag only), ALPH and VP8 in order. Verify RIFF and chunk sizes, padding, canvas and frame
  dimensions and exact end of file. The existing validator constructs a decoder and sets limits
  (`server/lib/src/valueset/image/mod.rs:181-204`). Budget new server work for the container checks, bounded pixel
  decode and malformed and animated fixtures. Reuse the installed decoder (`server/lib/Cargo.toml:81-87`).
  Raw alpha data is exactly one byte per pixel. The locked decoder verifies the VP8 and compressed alpha streams.
  Version 1 accepts unused bytes inside decoder-validated VP8 and compressed ALPH chunks. Those bytes are stored as
  supplied, included in the digest and served publicly as part of the image.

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
legibility, background seams and transparency on actual 2× screens before release.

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
time at the cap with a representative directory. Settle the caps before the first release. If measurements require a
lower limit, revise the design and repeat the tests before shipping. Do not raise a shared frame limit for artwork.

The write transaction holds the single write ticket (`server/lib/src/server/mod.rs:289-290` and `:2220`). On
`reload_domain_info` compare the stored revision to the snapshot's before decoding. Reuse the immutable branding
snapshot when the bytes have the same digest, including a known unavailable result. Do this only within the same process
and domain. Do not cache fallback names, legacy images or other domain fields in it. Reload those as usual. A changed
revision, removal or cold start must build the corresponding state.

The decoder processes at most one image at a time inside the write transaction. Image sides are capped at 1024 pixels
and input at 256 KiB per image, with smaller limits for marks. PNG inflation is capped at about 8 MiB for scanlines
and filters. For compressed WebP alpha, the pixel buffers, VP8 planes, alpha scratch and Huffman tables put the
estimated transient peak of roughly 50–70 MB. This is a calculation from the decoder's allocations, with no peak measurement
or enforced limit on total decoder memory. Huffman-table allocations depend on the compressed contents.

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
The pixel decode boundary catches unwinding panics and treats the image as invalid, so stored records take the same
unbranded fallback. Process-aborting failures, including exhaustion of memory, cannot be caught by this boundary.
This fallback applies only within a structurally valid binary attribute. Preserve existing database, schema, domain and
transport error handling. Oversized replication frames remain a separate operational risk.

### Upgrade and rollback

Level 18 loads compiled schema locally (`server/lib/src/server/mod.rs:2716-2719`,
`server/lib/src/server/migrations.rs:1094-1104` and `:1248`). Use one pilot patch (11 if still available) for the
attribute, default rights and complete theme. Startup raises the local patch and runs migration hooks
(`server/lib/src/server/migrations.rs:206-229`, `server/lib/src/server/mod.rs:3145-3157`). Seed no theme. For every
publish require the installed attribute, domain level 18 and at least the branding patch on the writer.

Every replica must run the same complete build before publishing begins. A local patch check cannot establish that other
replicas can read the theme.

Two builds reading version 1 must accept and reject exactly the same stored bytes, including on cold start. Any change
to that set after release requires a new format version, a coordinated patch and a plan for reading or migrating old
themes. This includes adding an optional field (older readers reject unknown fields), tightening or relaxing a rule and
changing a size cap. Pin both accepted and rejected records. Run them against every decoder update, including `image`
and `lodepng` (`server/lib/Cargo.toml:81-87`).

Both replication level bounds are 18 (`server/lib/src/constants/mod.rs:147-150`). Incremental data checks patch
equality, but development-tainted peers substitute `u32::MAX`. Refresh checks the level and development status, without
an equivalent patch comparison (`server/lib/src/repl/supplier.rs:346-353`, `server/lib/src/repl/consumer.rs:454-470` and
`:813-833`). **Keep old and new builds isolated throughout the upgrade.**

Follow the [pilot procedure](../../server_updates.md#114-pilot-patch-level-4). Before upgrading, check direct and
inherited membership of `domain_admins`, including `system_admins`. These administrators will be able to change what
everyone sees before signing in. Inventory every peer including offline and API-only peers. Pause traffic and
replication, and back up each replica with its exact build. Start all on the same new build in isolation. Verify schema,
patch and effective rights on each. Resume replication, verify convergence with the existing site and test the public
projection on every backend, then reopen traffic and publishing. Keep old peers fenced, including from full refresh.
Older clients can ignore the optional site field. A missing field on an older server means legacy presentation only.

**Never start the old build on an upgraded database.** Startup refuses a higher domain level but the patch check only
raises lower patches (`server/lib/src/server/migrations.rs:182-189` and `:206-230`). Do not rely on it to refuse a newer
patch at the same level. A theme reset cannot undo schema migration. Account for intervening directory writes before any
restore. For rollback, restore each pre-upgrade backup in isolation with the exact build that created it and follow the
existing recovery steps.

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

Limit the complete JSON request to 1100 KiB before buffering. Bound nesting, fields and base64 lengths. Enforce the
per-image, aggregate and stored record limits after decoding. Reject unsupported media with 415, oversized bodies with
413 and invalid fields with 400 and safe field errors. Require authentication (401) and permission (403) before
revealing current state. Keep administrative responses and errors non-cacheable.

Use the existing revision and 409 conflict pattern (`server/lib/src/idm/scim_outbound/admin/mod.rs:122-127`,
`server/core/src/https/v1_scim_outbound.rs:16-21`). A save resubmits every asset. Without the local check, changing a
colour in an old tab would silently undo another editor's new logo even on a single server. Compare the content revision
in the write transaction. On mismatch make no change and require reload. This covers edits already known to the writer.
It cannot detect an edit still on another replica. No new conditional HTTP headers or merge editor.

### JSON contract

The first two examples show the same split theme with a sample revision and a one-pixel PNG for brevity. Revisions and
image digests are 64 lowercase hexadecimal characters, except for the literal revision `"unset"` when the attribute is
absent. The image digest covers the stored image bytes alone. Use padded standard base64 without whitespace on the admin
API. Omit absent options and slots. The only nullable values are the whole theme on reset and the admin response theme
when no editable value exists.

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
    "layout": "split",
    "surface": "paper",
    "welcome": {},
    "sign_in": "85eb037805891a937cf560160a2cce5a3924f07fbdd33a2dcb8dfc517318e0c4"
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
    "layout": "split",
    "surface": "paper",
    "welcome": {},
    "sign_in": {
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

Require both keys. For a full replacement use the admin GET theme shape with `"format": 1` and at least one setting.
Every image field uses the same object on the admin API and a digest on the public API. Accept `image/png` for all slots
and `image/webp` for illustrations only. The `layout` and `surface` strings, palette and optional `welcome` object have
the same shape publicly and privately. Omit `welcome` to disable the card, send `{}` for the standard greeting or
`{"heading":"Welcome"}` for custom text.

**Errors.** Follow the existing single-key `OperationError` encoding (`proto/src/internal/error.rs:64-66`,
`server/ui/src/api/request.ts:53-75`). Add a typed `InvalidBranding` error for a field failure (400).

```json
{ "invalidbranding": { "field": "palette.accent", "reason": "contrast" } }
```

Report the first failing path relative to `theme` from a fixed list of known fields, or `theme` for a record error. Use
reason codes `invalid`, `unsupported`, `contrast`, `dimensions` or `size`. Localise messages in the client. Never echo
an unknown key or value. Use `"invalidvaluestate"` for malformed requests and `"invalidstate"` for a stale revision
(409). Keep the operation ID in the existing response header.
A well-formed theme object with extra keys and a missing or ill-typed format reports `format: invalid`.

### Who can publish

The owner explicitly approved a change to the default rights of the built-in `domain_admins` group. Its members may
publish and reset branding by default. Extend `idm_acp_domain_admin` with search, modify-present and modify-remove on
`domain_ui_branding` only. Add the attribute to the protected domain list. Members of `system_admins` inherit the grant.
Leave the default rights of `idm_admins`, OAuth2 managers and ordinary users unchanged.

The built-in profile already grants search on `class` and `uuid` for the live domain entry
(`server/lib/src/migration_data/dl_1_13/access.rs:736-757`). The migration leaves those rights, the receiver and the
target unchanged. Use the idempotent helper, which leaves a deleted profile absent
(`server/lib/src/server/migrations.rs:1383-1406`). Users cannot edit this built-in profile through normal operations
(`server/lib/src/constants/uuids.rs:464` and `:563`, `server/lib/src/server/access/modify.rs:387-397` and `:489-498`).
If the database was altered outside normal operations, check the profile's actual receiver and target before upgrade.

For a separate publishing group, scope the grant to the live domain UUID. Give it search on `class`, `uuid` and
`domain_ui_branding`, and modify-present and modify-remove on `domain_ui_branding` alone. Both the Settings lookup and
the generic purge filter on `uuid` and `class` (`server/lib/src/server/mod.rs:1832-1860`,
`server/core/src/https/v1.rs:2700-2718`, `server/lib/src/event.rs:609-617`). If the caller lacks search on even one of
those attributes, the entry is hidden and the operation can report no matching entries
(`server/lib/src/server/access/mod.rs:322-343`, `server/lib/src/server/modify.rs:55-76`). Delegation grants no right to
change email login, the domain name, existing images, OAuth2 settings or access profiles.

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
   applicable art and follow the [fallback for that screen](#layout-and-illustrations) on failure. Use the legacy
   `/v1/site/image` only in its existing image context when `has_image` is true. Bound retries to one attempt per
   distinct source. Point the icon and touch links at the selected PNG, updating the favicon MIME type too. Restore
   packaged links on error or reset. Browser and installed home-screen icon caches can lag. Do not add a service worker
   or a PWA manifest. If a manifest returns later, derive its icons from the same snapshot and keep its scope, identity
   and start address fixed.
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
   (`server/ui/src/session/queries.ts:20-24`, `server/ui/src/login/SignIn.tsx:240-253`). Pin the theme during an active
   flow while continuing to refresh feature flags. The [step](#when-to-show-the-split) still determines whether to show
   the split. Revalidate on a new flow, return to the applications page and after publish or reset. Do not replace the
   form, lose focus or clear entered values on a background refresh.

## Editing and recovering a theme

Keep the email setting where it is. Add a Branding card that says whether there is branding and links to a separate
editor at `/ui/settings/branding`. The link is **Set up**, **Change** or **View**, as permitted. The editor has the
preview, the controls, **Import**, **Export**, **Publish** and **Reset branding**. Distinguish loading, access denied
and request failure from the three states returned by the admin GET (`unset`, `ready` and `unavailable`). Say
prominently that all published words and pictures are public, even the applications artwork.

- Pair three colour pickers with labelled hex inputs, live contrast ratios and field errors. Show the site name, an
  upload and remove control per slot, accepted file types, dimensions and remaining budget. Offer centred or split
  sign-in, plain or paper decoration and an optional welcome card with a custom heading. Show the standard greeting when
  no heading is supplied.
- Keep drafts in memory. Use inert components and synthetic content to preview both widths and modes. Limit local
  previews to checked, bounded raster data URLs in image elements. No live login, external requests or public draft.
- Show the complete result, fallback changes and real origin before publishing. Confirm reset with the logo that will
  return. On a lost response report the outcome as unknown and read back before another save. Never retry automatically.
- The draft is what the user has made in their own session. Only they discard it, or the answer to this page's own
  request that publishes just that draft. It also ends with the page: when they confirm leaving it, reload it, sign out
  or change the account. Nothing about access, the session or any read removes it. The server refuses what the user may
  not change.
- Decide what the user can see and do in two functions of `server/ui/src/branding`. `factsOf` says what each answer
  permits, refuses or leaves unknown, and `accessOf` what follows from that. Only the last answer counts, if it has the
  value, came without an error, is for the session as it is now and nothing loads it again. Everything else is unknown,
  and never a refusal. An answer about what the user can administer that doesn't mention the settings is unknown too.
  - Only send a request if the session, what the user can administer, what they can do with the domain and the branding
    itself are all known, all of it permits the change and editing is unlocked. Otherwise the dialog says why or what it
    waits for, and offers to try again after a failure.
  - Look at this again in the query client just before the request, and not at what the page shows, which can be from a
    moment before. The client must also still have the branding that the user confirms.
  - If editing has locked, ask to unlock it. If it has not and the server permits no change, say that the account can't
    publish or reset the branding here right now. Show the draft without controls, and offer to export or discard it.
    The server says the same if the elevation has just expired, so this can be wrong for a moment. It ends with the next
    answer. While that loads again or if it fails, the controls stay as they were, but the page says that it is checking
    or could not find out, and not that the user can't.
  - If the server refuses the domain or the branding with `403` or `404`, or says that the user can't view it, say so.
    Remove what it has sent, end requests for that, and close the dialogs with any file that was only chosen. Keep the
    draft without showing it, and compare it with a new read once the user can view the branding again. Viewing does not
    depend on elevation. Without an answer about what the user can administer, nothing is refused.
- Treat a 5xx on save as an unknown outcome too, except the documented `503` with `"temporarilyunavailable"`, and keep
  its operation ID visible. The server only gives that `503` to publishing, and a reset works without the upgrade, so
  only say that the upgrade is not complete when publishing. The read does not settle that request, which can still take
  effect. After a lost answer or a 409, a successful explicit Load allows a fresh confirmation, subject to access.
  Another read that takes its place does not. The note about unknown outcomes survives that Load with all operation IDs,
  and the next confirmation has it too. Leaving or reloading the page ends the note.
- Take what the page compares and replaces only from reads, never from the answer to a save. Reads keep the whole draft,
  including one that matches. Any later read that returns different branding, even if a still later read returns the
  first again, and any change of the draft permanently invalidate an open confirmation.
- Include export and import in the editor and CLI. Export the complete ready theme from the authenticated GET. Validate
  an import like an edit. In the editor, preview it before publishing. Submit it through PUT with the destination's
  current revision. Verify the resulting revision on each replica. Keep no server-side drafts or history.
- For recovery without the editor, provide `kanidm system domain branding reset` using the existing unconditional purge.
  Warn that it removes the current theme even if it has changed.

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

Review the following changes separately on `integration/ui-branding`. Keep the schema, migration and HTTP endpoints in
distinct commits. Only the complete set may enter the pilot release branch. Use intermediate builds solely for isolated
tests. Builds that share a patch can still differ in their readers and validators. An incomplete peer could accept the
bytes without displaying a theme or reporting an error.

1. **Schema and access migration.** Follow the email-login patch 9 model in `ea9d39028cf413c07d36e835da898b52a97b13f1`.
   Register the optional attribute in the compiled level 18 schema and extend the protected list. In the migration
   commit raise the target patch to 11 if available, extend the domain administrator profile at startup and add one
   entry to [Server updates](../../server_updates.md). Test a fresh domain, upgrades from patch 10 and earlier, repeated
   startup, fixtures with missing or altered built-in profiles, inherited and delegated permissions and no default
   theme. Verify the new default for `domain_admins` and unchanged rights for `idm_admins`. Check that the migration
   leaves the receiver, target and all other attribute grants unchanged.
2. **Storage, validation and replication.** Implement the complete version 1 record, domain plugin checks for the
   installed schema, level and patch on publish, snapshot fallback and tracing. Assert `serde_with::Bytes` gives CBOR
   byte strings and the maximum image set fits the record cap. Pin accepted and rejected fixtures and their digests.
   Check unchanged revision reuse, redacted debug output, PNG metadata removal before hashing, interlace, indexed
   transparency, greyscale, malformed chunks, APNG and trailers. Test the WebP container and bounded decode, including
   alpha, animation and malformed files. Run deterministic mutations of PNG filter bytes and scanline lengths and of
   the WebP VP8 and compressed ALPH payloads, keeping the outer framing valid so the samples reach the codecs.
   Coverage-guided fuzzing was not performed. Test the individual and combined budgets and both contrast inequalities
   at and around the threshold.

   The compressed-alpha fixtures use a synthetic 32 × 32 RGBA PNG with RGB (160, 120, 80) and alpha alternating
   between 224 and 32 in 8 × 8 squares, with 224 in the top-left corner. Encode it with `cwebp` 1.6.0 using
   `-q 80 -alpha_q 100 -alpha_method 1 -metadata none`. The accepted trailing-byte variant appends eight
   `0xa5` bytes to ALPH. The rejected variant keeps only the first two ALPH bytes. Both variants update the ALPH
   and RIFF sizes and preserve the VP8 chunk.

   Use `#[qs_pair_test]` (`server/lib/src/repl/tests.rs:2064-2079`) for refresh, incremental updates, concurrent
   replacements, equal timestamps, reset racing publish and unrelated domain writes in both orders. Compare stored
   bytes, snapshots and asset maps after convergence. Measure the maximum record's cost on writes, refresh and backup.

   For each invalid-content case, publish a valid theme and replicate it. Verify the consumer has its snapshot and
   assets. Before the next exchange, publish a different valid theme on the supplier and commit a credential change and
   a revocation there. Incremental replication includes only attributes changed in the requested range
   (`server/lib/src/repl/proto.rs:346-379`). Check that the next batch contains the second theme and both other changes.

   In the test only, serialise the batch to JSON, replace just the second theme's byte vector in the domain metadata and
   deserialise it for the consumer. Preserve the binary value type, change IDs and other entries. Repeat with a full
   refresh (`server/lib/src/repl/tests.rs:379-393`, `:456-470` and `:916-923`). This keeps validation on ordinary writes
   intact. Try malformed, oversized and unknown-version records. Check both unrelated changes arrive, the injected bytes
   survive, the snapshot is unavailable and the asset map is empty. Back up the consumer before reset. Check cold start
   after restart and restore, then verify reset works (`server/lib/src/be/mod.rs:2816`). Test failed commits separately
   (`server/lib/src/server/atomicity_tests.rs:44-66`).
3. **HTTP API and CLI.** Add actors, routes, typed client, OpenAPI, discovery and CLI reset, export and import. Amend
   the [web client contract](web_client_api.md) for the optional site field, digest-only caching exception, settings
   operations and error shapes (`book/src/developers/designs/web_client_api.md:211-230`, `:319` and `:1184-1192`). Share
   JSON fixtures for both layouts with step 4. Extend `server/testkit/tests/testkit/session.rs:582-644`,
   `administration.rs:1206-1273` and `https_middleware.rs:97-162` in that directory. Test the minimum delegated grant
   and denial with each filter attribute missing in turn. Check stale revisions, generic and batch purge, read-only
   identity versus replica role, logs, headers, public responses, request limits and export and reimport of all seven
   images.

   Repeat the invalid-content cases over HTTP. The library pair uses `example.com` (`server/lib/src/testkit.rs:57-85`
   and `:115-131`). The HTTP fixture starts one server on `localhost` (`server/testkit/src/lib.rs:80-128`). Follow the
   backup and restore pattern in the login test (`server/testkit/tests/testkit/login.rs:392-426`). Publish a valid theme
   on a temporary file-backed HTTP test server, stop it and make an uncompressed JSON backup. For each case, replace
   only the branding byte vector in a fresh copy with the same invalid data used in step 2. Configure a fresh temporary
   database path, the `localhost` domain and the original test origin. Restore the copy with `restore_server_core`, then
   pass the same configuration to `setup_async_test`. Verify `/v1/site` omits branding, old and rejected digests return
   non-cacheable 404s, the authorised admin GET reports `unavailable` without bytes and reset restores `unset`. Use the
   library pair for automated convergence tests and step 6 for two live processes.
4. **Client display.** Draw each affected screen and its loading and failure states on the Design canvas. Obtain the
   owner's approval of each screen before writing its UI code. Include both modes, phone and desktop, the stock button
   and the dark card edge against teal. Keep the canvas matched to the app as it changes. Add site parsing, the shared
   first-load check, scoped palette, 6 pixel focus clearance, marks, fallbacks, both layouts, paper and welcome. Check
   representative exports on actual displays before release.

   Use Vitest and Playwright. Verify a split first attempt, centred password and key prompts, centred blocked and
   leaving messages, centred OAuth2 sign-in and consent, and return to username. Delay the server response on retries
   after a missing username, an unknown username and a server error. Check the card stays centred throughout each retry.
   Verify focus, selection, error announcements and visibility of the field and error at 320 CSS pixels, at 400% zoom
   and with the on-screen keyboard open. Test browser Back and a persisted `pageshow` separately. Extend the login cases
   in `server/ui/e2e/mock/login.spec.ts:275-292` and `:336-374`.

   Check present, absent and failed art in both layouts. For each split surface (plain and paper), remove the
   illustration or make it fail to load. Test a light branding logo and then a failed logo. Check that the surface and
   rule disappear, the logo sits on the panel or stock hero, and fallback plates and the site name stay readable. Verify
   recovery confirmation, no help art on general errors or warnings, explicit sign-out versus expiry and no duplicate
   logos. Test welcome off and on, reading order from the focused heading and an empty application list. Check the stock
   phone header, solid selection, hover, busy sign-out and focus near the contrast boundary in both navigation layouts.
   Test skip-link focus, unchanged profile initials, the credential editor plate, failed logo text and isolated names
   with mixed direction and literal angle brackets. On direct visits to every route above, mock slow, failed and
   malformed site responses, unknown formats and stale image 404s. Verify first paint, pagehide during the wait, legacy
   and packaged plates, keyboard, screen readers, forced colours and real CSP. Exercise login, recovery, consent and
   elevation with and without branding.
5. **Settings and operator guide.** Draw Settings, editor, previews and publish and reset confirmations on the Design
   canvas and obtain the owner's approval for each before coding it. Keep the canvas and shipped screens in sync. Extend
   `server/ui/e2e/kanidmd/settings.spec.ts:16-46` with allowed, delegated, denied and expired edits, preview of both
   layouts, stale saves, import, export and reset. Document public exposure, limits, precedence, backup, rollout and CLI
   recovery in [Customising](../../customising.md). Rehearse recovery without the browser.
6. **Release rehearsal.** Use the complete candidate build and disposable copies of two patch 10 replicas behind a load
   balancer. Follow [upgrade and rollback](#upgrade-and-rollback), including the coordinated pause, backups, isolated
   starts and rights checks. Publish a synthetic theme at the 768 KiB image cap. Check the revision, public site, images
   and rendered result on both replicas and through the load balancer. Reset, check both return to the original site,
   then publish again and verify convergence. Pause traffic and replication again for the rollback test. Restore each
   matching pre-upgrade backup with its original build in isolation. Verify the old patch, rights, site and replication
   between the restored peers. Record build identifiers, data and backup sizes, timings for upgrade, convergence and
   restore, and results for the maintainer's review.

For implementation, start with `cargo fmt --all -- --check` and focused `cargo test --locked` runs for the library, core
and testkit, then `cargo build --locked --workspace` and applicable CI. Use `make build/web-client` and the
[client checks](https://github.com/andrewreid/kanidm/blob/f9912fc6f95647f84ee379d0e34e0953dcb063f5/server/ui/README.md#checks)
including `pnpm test:browser` with the mock API and `pnpm test:kanidmd` in both UI roles. Check the book with
`make doc/format`.

## Decision record

1. Ship the complete theme in one release, with one patch and one coordinated upgrade.
2. Give `domain_admins` publishing rights by default. Leave `idm_admins` unchanged.
3. Prefer the branding logo, then the domain image, then the packaged logo.
4. Limit the three colours to navigation and the public surround. Keep the stock card, button, links, workspace, dark
   mode, profile banner and status colours. The current item uses solid accent with panel-coloured text. On phones keep
   the top bar stock and brand the opened menu.
5. Accept PNG marks and static PNG or lossy WebP illustrations within 768 KiB total. Reject SVG uploads for branding.
   Keep help art off general errors and security warnings.
6. Offer centred sign-in or one responsive split for the clean username step. Centre password, consent and errors under
   the logo. Layout changes must never remount the form. Use built-in paper and standard headings only. The plain
   welcome card between the Applications heading and search is off by default.
