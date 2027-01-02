# UI branding

Status: proposed for the `andrewreid/kanidm` downstream fork. This extends the
[web client and HTTP API](web_client_api.md). It does not describe settings available today.

Baseline: `f9912fc6f95647f84ee379d0e34e0953dcb063f5`, on the 1.14 pilot line. The workspace says `1.13.0-dev`
(`Cargo.toml:2`). The target is domain level 18, patch 10 (`server/lib/src/constants/mod.rs:98-115`). Source references
below are relative to the repository root at that commit unless marked upstream.

## Recommendation

Let a domain administrator open **Settings → Branding**, preview the site at phone and desktop widths and publish one
complete theme. Keep the sign-in form, its instructions and every security decision in Kanidm. Anyone can see the
published design before signing in. Sites which do nothing keep their current appearance.

Ship the essentials first. Add one illustrated layout once the small version has proved the publishing and recovery
paths. Keep the illustrated option as the upper limit.

| Scope                               | What the design study gets                                                                                                                                               | Cost and limits                                                                                                                                                                                                                                                     |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1. Essentials                       | A short site label, teal surround and sidebar, ivory lettering, gold accent, a large logo, a small sidebar shield and a star shared by the tab and home screen.          | One editor, colour checks, three small uploads and the replication work below. Keeps the centred page, current type, plain background and applications list. No crest panel, changing mascots or banner.                                                            |
| 2. Illustrated, recommended ceiling | Adds the crest beside sign-in, smaller art above it on phones, separate recovery and farewell illustrations, serif display headings, a paper effect and a welcome panel. | More image traffic, layout and accessibility tests. Two layouts and fixed placements. Approximates the study without reproducing its exact texture, gradients, ornaments, spacing, font on every device or mock controls.                                           |
| 3. CSS or HTML templates, decline   | Could reproduce even the exact masks, backgrounds, positions and rewritten forms.                                                                                        | Makes page structure a public extension interface. Every release would need compatibility and security review for arbitrary combinations. CSS alone can obscure a warning or make one action look like another. Templates can introduce new inputs or destinations. |

The study is a placement test. Its desktop split is 54/46 and it stacks at 830 CSS pixels. Treat these as design
references. Let the client choose the breakpoint and preserve room for long messages, zoom and the on-screen keyboard.
Use synthetic examples in tests and the book. No family artwork, prototype code or default family theme ships.

### Which parts of the three designs to keep

All three directions can be built from fixed components. None requires arbitrary CSS. The difference is how many layouts
the client must maintain through changes to sign-in.

- **B, centred card (tier 1).** Keep the current card and recolour its surround. Show the new large logo directly on the
  surround. Preserve the card's own surface and accessible controls. This is the least expensive option for sites that
  want a recognisable login without preparing illustrations.
- **A, split (tier 2).** Give the crest its own panel and stack the compact mascot above the form on phones. This covers
  the study's responsive composition. Place the existing form on the branded side, where a gold primary action can sit
  directly on teal. The same layout handles help and farewell art. It takes a second set of layout tests, without
  duplicating the authentication components.
- **C, booklet (defer).** An open passport puts the form on the right-hand page. Its spine, page edges and crops demand
  specially composed artwork, and a long form or narrow viewport needs a separate reflow design. If there is demand
  later, add a tested client layout using the same slots and a compact fallback. Keep it out of both shipping tiers.

The design sketches use ten colours per mode and four additional sign-in colours. Expose only three per mode. Each extra
editable pair would have to work across every surface and interaction state that uses it.

| Requested colours                             | Decision                                                                                                                                                                   |
| --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Background, surface, text, quiet text, border | Retain the client's light and dark workspace and card pairs. Keep the field border fixed too.                                                                              |
| Sidebar, hero                                 | Tier 1 uses one `panel` colour for both and `lettering` for text on it. Quiet text on it keeps the same contrast.                                                          |
| Primary, text on primary, link, accent        | Tier 1 uses `accent` for links and primary fills on the branded panel, with `panel` as the button text colour. On standard surfaces keep the existing mode-specific pairs. |
| Hero line                                     | Keep the client-drawn rosette and derive the decorative stroke from the lettering. No separate picker.                                                                     |
| Illustration panel, panel rule                | Tier 2 pairs the background and rule in a built-in plain or paper treatment. These are distinct from the branded `panel` behind text.                                      |

Keep field outlines, focus indicators, status colours, the **Editing unlocked** mark and all sign-in, consent, warning
and error wording under client control. A site can supply a name, never the surrounding instruction.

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

`PrivateBinary` keeps the payload out of generic SCIM responses and refuses ordinary string and SCIM value writes
(`server/lib/src/valueset/binary.rs:97-115`, `server/lib/src/server/mod.rs:955`,
`server/lib/src/server/scim.rs:512-514`). It provides neither encryption nor content validation. A dedicated operation
must also cover removal. Keep a single checked representation in the server library and share the immutable, validated
result through the domain snapshot. Do no image decoding on a public read.

### Format 1

| Field           | Accepted value                                              | If omitted                     |
| --------------- | ----------------------------------------------------------- | ------------------------------ |
| `label`         | 1–40 Unicode scalar values, at most 160 UTF-8 bytes         | Existing site display name     |
| `light`, `dark` | Each a complete triple of `panel`, `lettering` and `accent` | Existing colours for that mode |
| `logo`          | Static PNG, at most 512 × 512 and 64 KiB                    | Bundled logo while branded     |
| `sidebar_mark`  | Square static PNG, 32–256 pixels per side, at most 32 KiB   | Large logo scaled to fit       |
| `icon`          | One 180 × 180 static PNG, at most 32 KiB                    | Bundled tab and touch icons    |

Show the new logo at up to 112 CSS pixels high without the white plate. Use the square mark at 32–64 CSS pixels in
navigation. Preview both against the actual background in both modes, and keep a readable site name even if the art
blends into the background. Leave existing unbranded sites' image plates alone. The browser scales the touch icon for
the tab. Preview it at 16 and 32 pixels and prefer a simple silhouette. Cut a second favicon upload unless a distinct
small drawing proves necessary.

The label is a name in the sidebar, page title and the fixed “Sign in to …” heading. Keep the real site origin visible
separately, derived from the browser location. Never substitute the label for an OAuth2 client, issuer, account, relying
party, email sender or credential issuer. Show the existing domain name settings separately in the preview so an
administrator can tell which name will appear elsewhere.

Both palettes are optional. Offer **Copy to dark** explicitly. Use opaque sRGB `#RRGGBB` only, accepting lowercase and
storing uppercase. Reject whitespace, alpha, expressions, URLs and partial triples. Use the panel behind lettering and
accent links, and panel-coloured text on accent buttons. Apply only to the public surround, navigation and specified
primary actions on that panel. Keep the workspace, field surfaces, security messages, errors and destructive actions on
client-owned pairs. Never map the accent onto all primary buttons.

Reject a palette below 4.5:1 for either text pairing in either mode. Use the
[WCAG contrast calculation](https://www.w3.org/TR/WCAG22/#contrast-minimum) without rounding, even for large text.
Require at least 3:1 for [control boundaries and state indicators](https://www.w3.org/TR/WCAG22/#non-text-contrast)
against adjacent colours. Use a client-owned contrasting outline on variable surfaces, with separate inner and outer
edges where necessary. Keep focus visible in forced colours. Test hover, current, pressed, disabled and focus states,
including the actual composited background. Avoid translucent overlays behind text.

For example, `#FFF7E3` on `#052C36` gives about 13.85:1. `#052C36` on `#F6CE80` gives about 9.90:1. Gold against ivory
is only 1.40:1, so it cannot carry text or define a button edge there. The current light link `#2B4AA0` on teal is only
1.82:1 (`server/ui/src/styles/tokens.css:23`). Use gold for a link on teal and retain the standard blue on the light
card. Validate against the actual surface in each mode, even when the administrator copies a palette. Add both failures
as regression tests.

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

Cut separate ornament and panel texture uploads. Use the rosette and the built-in paper option. Prepare edge fades,
glows and any intentional crops in the art itself. Fit the complete export into its box. This keeps the form clear of
arbitrary overlays and avoids another set of image requests and crop controls.

A missing illustration uses the shared logo at logo size, then the bundled mark. Never stretch a small logo into a full
panel. Keep art decorative, non-interactive and in a bounded box outside the form. Collapse it first on short screens.
Limit the banner to the applications page. Any personalised greeting uses the signed-in session locally. There is no
user interpolation language, uploaded font, custom breakpoint, remote URL, alternate form, editable instruction, footer
link, per-application skin or additional set of dark images.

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

- The server rejects unknown fields, duplicate keys, unsupported versions and ill-typed or empty values. Text is a
  single trimmed line. Reject control and bidi formatting characters, line separators, angle brackets and markup. Render
  text nodes with direction isolation and wrapping. Never interpret HTML, Markdown, links or translation keys.
- Accept static PNG for marks. For illustrations accept static PNG or WebP, at most 1024 × 1024 and 256 KiB each. Cap
  all image bytes together at 128 KiB in format 1 and 768 KiB in format 2. Cap stored records at 144 and 784 KiB
  respectively. The study's four 1254 × 1254 PNG masters exceed both legacy limits. Check prepared exports separately.
  Four files can each meet the legacy limits and together exceed the theme budget. Show both limits before upload and
  test the whole set, including marks, before committing to the illustrated tier.
- Check size before allocation, inspect signatures and dimensions before full decoding, enforce nonzero dimensions,
  pixel, allocation and work limits, and decode one image at a time with bounded concurrency. Require the declared type
  to match. Accept only a single complete still image with no animation, metadata carrying private information, extra
  payload or trailer. Use a strict chunk allowlist and reject unsupported encodings. Discard filenames. Reuse the
  existing PNG checks and decoders (`server/lib/Cargo.toml:81-87`). Reject SVG outright, including SVG with scripts,
  embedded HTML or external references, and reject ICO, GIF and disguised files. Never convert an existing domain or
  client image into a branding asset automatically.
- Removing a field restores its documented fallback. **Reset branding** purges only `domain_ui_branding`. An absent
  attribute restores today's name, domain image if present, packaged icons and layout. An active theme owns its images
  independently so a concurrent legacy image edit cannot change the published set. Explain this on first publish and
  before reset. Leave the user's light/dark preference alone.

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

Suppose A and B both serve revision R. A publishes green while B is disconnected. A shows green and B still shows R. An
editor on A trying to save a draft based on R now gets a precondition failure. An editor on B can still publish blue
based on R. Both saves can succeed locally. If blue has the greater change ID, both eventually show all of blue. A
concurrent reset competes the same way. Clock skew can affect the winner. No quorum, global ordering of clicks,
automatic field merge or guaranteed read-after-write through a load balancer is implied.

Show **Published on this server** with the revision. Recheck on reopening Settings and offer comparison and deliberate
reapplication of a saved draft if it differs. A change in the observed revision can also mean a lagging replica. For a
coordinated launch, drain stale UI backends and compare the revision and asset responses directly on each backend before
returning it to the pool. Ordinary deployments can accept temporary differences between page loads.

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
array, before other entries and framing. A full refresh and every logical backup include it. Backup collects entries and
serialises the whole JSON document before optional gzip (`server/lib/src/be/mod.rs:1066-1115`). Measure entry read cost,
peak memory, refresh headroom, backup size and restore time at the cap with a representative directory. Lower the cap if
needed. Do not raise a shared frame limit for artwork.

Validate the stored envelope on receipt before applying domain metadata, including refresh, and on restore before
publication. Reject a malformed or unknown record as a unit, report the peer and operation, preserve the previous
committed snapshot and repair or upgrade before retrying. Ordinary schema failure during incremental merge can put an
entry into conflict (`server/lib/src/entry.rs:1105-1123`). Avoid using that as recovery for the domain entry. A client
which cannot render valid newer branding falls back to the packaged presentation and leaves login usable.

### Upgrade and rollback

Level 18 loads compiled schema locally (`server/lib/src/server/mod.rs:2716-2719`,
`server/lib/src/server/migrations.rs:1094-1104` and `:1248`). Use the next available pilot patch (11 if still free) for
the new attribute and rights. Startup raises the local patch and runs migration hooks
(`server/lib/src/server/migrations.rs:206-229`, `server/lib/src/server/mod.rs:3145-3157`). Do not seed any theme. Gate
publication on the installed schema and required level and patch. Require a further compatible rollout before writing
format 2. A local patch check cannot prove that the other servers are ready.

Both replication level bounds are 18 (`server/lib/src/constants/mod.rs:147-150`). Incremental data checks patch
equality, but development-tainted peers substitute `u32::MAX`. Refresh checks the level and development status, without
an equivalent patch comparison (`server/lib/src/repl/supplier.rs:346-353`, `server/lib/src/repl/consumer.rs:454-470` and
`:813-833`). **Do not replicate between these builds during upgrade.**

Follow the [pilot procedure](../../server_updates.md#114-pilot-patch-level-4). Pause traffic and replication, inventory
every peer including offline and API-only peers, and back each up with its exact build. Start all on the same new build
in isolation. Verify schema, patch and effective rights on each. Resume replication, verify convergence with the default
site, then reopen traffic and publishing. Keep old peers fenced, including from full refresh. Older clients can ignore
the optional site field. A missing field on an older server means legacy presentation only. Roll back binaries by
restoring each matching pre-upgrade backup in isolation and following the existing recovery steps. A theme reset cannot
undo schema migration. Account for intervening directory writes before any restore.

## HTTP API and access

Extend the existing actors. Keep the static index identical for every request. Document the following additions in
OpenAPI and validate the responses in `server/ui/src/api`.

| Operation                        | Contract                                                                                                                                                                                                                                                     |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `GET /v1/site`                   | Add optional `branding` from the same committed snapshot as the existing five fields. Omit it when unset. Include format, revision, selected colours, label, presentation choices, welcome heading and a map of occupied slots to content digests. No bytes. |
| `GET /v1/site/branding/{digest}` | Public. Return only an image whose SHA-256 digest is present in the local published record, with exact PNG or WebP media type. Otherwise 404.                                                                                                                |
| `GET /v1/domain/_branding`       | With search access, return the editable theme as JSON with base64 image bytes and media types, or JSON null. Return a strong ETag for the current revision, including a fixed tag for the unset state. This is also the export.                              |
| `PUT /v1/domain/_branding`       | Replace the entire theme from that JSON format. Require one specific strong `If-Match` tag. Validate imports exactly like edits. Return the saved representation and ETag after commit.                                                                      |
| `DELETE /v1/domain/_branding`    | Reset with the same precondition. Return JSON null and the unset ETag after commit.                                                                                                                                                                          |

Limit the complete JSON request before buffering to 192 KiB for format 1 and 1100 KiB once format 2 is supported. Allow
only JSON with bounded nesting, fields and base64 lengths. Enforce the smaller decoded limits for each format. Reject
unsupported media with 415, oversized bodies with 413 and invalid fields with 400 and safe field errors. Require
authentication (401) and permission (403) before revealing current state. Missing preconditions give 428, stale
ones 412. Reject weak, wildcard and multiple tags. Keep administrative responses and errors non-cacheable. An identical
authorised replacement leaves the change ID alone.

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

- Change `domain.view` to mean readable email login **or** readable branding on the domain. Check each card separately
  with `extAccessCheck`, even when the attribute has never been set. Include an optional `branding_writable_here`
  Boolean in `GET /v1/self/_administration` for local role and schema readiness. Absence disables the editor. Require
  search and both modify permissions for publishing and reset. Keep the existing unlock flow. A read-only session may
  see a permitted preview.
- In the read actor validate the identity and search the live domain as that identity. In the write actor check access
  before expensive decoding. Bound concurrent work outside the write lock. In the final write transaction validate the
  identity again at the current time, check scope, delegation, target, search and both modify rights, then compare the
  ETag against that transaction's current value. Use a caller-bound modify event for the exact UUID and class, reusing
  the normal access checks and commit. Never substitute a system identity.
- Restrict changes to this attribute to the checked publish and reset operations. Enforce that at the common server
  mutation boundary for ordinary and batch modifications, including purges with no new value. Carry the checked
  operation as server-only event context, never a flag accepted from a request. Reject raw, generic domain, sync and
  SCIM attempts, including mixed changes, atomically. The domain plugin already handles both modify paths and preserving
  unchanged values (`server/lib/src/plugins/domain.rs:40-80`). Keep verified replication and restore separate from user
  actions.
- `WriteReplica` and `ReadOnlyReplica` serve the client. `WriteReplicaNoUI` still mounts the API
  (`server/core/src/https/mod.rs:200-219`). The role named read-only does not generally block modifications in this fork
  ([serving and builds](web_client_api.md#serving-and-builds)). For branding, explicitly refuse local publication and
  reset there with 403, report availability to the editor and permit replication and reads. Send writes to a writer,
  including the CLI on an API-only writer. Do not forward credentials or change the policy of unrelated operations.

### Loading a page

1. Keep link-token removal first and apply the user's theme before React. Reuse the site query and session check. Parse
   the optional theme independently so a bad theme cannot discard valid feature flags. Display a neutral loading surface
   until the palette, layout and name are ready. Apply them together before revealing the form. After a bounded wait
   (start with one second for branding), use the standard presentation for this flow. Never bypass the session check or
   wait for an illustration to allow sign-in.
2. Use fixed classes for layout and typography. In the same-origin bundled stylesheet provide separate, named rules for
   the two modes and preview. The client sets only three fixed custom properties per rule through the CSS object model
   after checking the hex values and contrast. No generated selectors, CSS strings, inline style or script elements,
   style attributes, `cssText`, uploaded fonts or policy changes. If the rules are unavailable, retain the packaged
   styles. Test the production build under its real policy.
3. Construct same-origin image paths locally from exact lowercase hex digests. Reserve image space, request only the
   applicable art and use the logo from the same revision or a packaged fallback on failure. Point the icon and touch
   links at the selected square PNG, restoring the packaged links on reset. Browser and installed home-screen icon
   caches can lag. Do not add a service worker or a PWA manifest. If a manifest returns later, derive its icons from the
   same snapshot and keep its scope, identity and start address fixed.
4. Keep `/v1/site` non-cacheable. For successful digest reads only use `private, max-age=3600, immutable`, a strong ETag
   from the bytes, `nosniff` and a restrictive image CSP (`default-src 'none'`, sandbox and no frame ancestors). Check
   local membership before a 304. Keep misses non-cacheable. Mount the image route outside the middleware that
   overwrites cache headers, retaining the origin and security layers. Extend the debug JSON check narrowly for this
   image path (`server/core/src/https/middleware/mod.rs:33-53`). No change to legacy image caching.
5. If A advertises an image B lacks, B must never substitute its own bytes under A's digest. Fall back for this view and
   refresh at the next page boundary. A reset removes references immediately on the writer. Cached or previously
   downloaded public bytes cannot be recalled. No extra affinity is needed for branding. Preserve the
   [affinity required for login](web_client_api.md#in-progress-login-cookie) and authorisation.
6. The site query currently has infinite stale time, and the username step can refetch it
   (`server/ui/src/session/queries.ts:20-24`, `server/ui/src/login/SignIn.tsx:240-253`). Pin presentation during an
   active flow while continuing to refresh feature flags. Revalidate on a new flow, return to the applications page and
   after publish or reset. Do not replace the form, lose focus or clear entered values on a background refresh.

## Editing and recovering a theme

Keep the email setting where it is. Add a Branding card with the current revision and **Preview**, **Edit**, **Export**,
**Import** and **Reset branding** as permitted. Show loading, denied, unsupported and unavailable states separately. Say
prominently that all published words and pictures are public, even the applications artwork.

- Pair colour pickers with labelled hex inputs, live contrast ratios and errors associated with their fields. Offer each
  mode, the short name, an upload and remove control per slot with dimensions, formats and remaining budget shown before
  selection. The illustrated version adds the layout, headings, surface and welcome controls.
- Keep drafts in memory. Preview the actual components with inert controls, synthetic content, both widths and both
  modes, scoped away from the editor. Validate size and type before local previews. Use only bounded raster data URLs
  generated from checked bytes in image elements. No live login, external requests or publicly stored draft.
- Show the complete result before publishing, including fallback changes and the real origin. Confirm reset with the
  name and logo that will return. Preserve the draft on validation or stale-version errors. On expiry require
  reauthentication and a fresh access and revision check. Clear drafts on logout, account change or lost access. On a
  lost response report the outcome as unknown and read back before offering another save. Never silently retry.
- Add `kanidm system domain branding` with `export`, `import` and `reset` using the same client API. Export the portable
  document and report its tag separately. Import and reset require the current destination tag. Offer export before
  replacement. Restore a known-good export as a new publish, or reset from the CLI if the UI is unusable. Verify the
  resulting revision on each replica. Keep no server-side draft or revision archive.

## Security review and verification

A compromised publisher can still impersonate an organisation in a picture or put misleading words in a name. Treat
publishing as control of a public identity surface. Encourage operators to review the export and preview together. Never
use artwork as evidence of who is asking for credentials. Keep the browser origin, application identity, consent
details, warnings, keyboard focus and every action visible and outside administrative control.

| Actor or failure                      | Required proof                                                                                                                                                                                                                                                             |
| ------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Malicious publisher or imported file  | Reject SVG with script or external references, wrong MIME, polyglots, animation, trailers, corrupt or oversized compressed input, huge dimensions, duplicate keys, markup, bidi controls, CSS expressions and low contrast. No partial save or additional network request. |
| Hostile site or stale session         | Reject cross-origin cookie writes, expired elevation, revoked delegation, read-only scope, wrong target, partial permissions and generic purge. Compare the entry, change ID and public snapshot before and after denial.                                                  |
| Misleading artwork or hidden controls | Test fake buttons in art, maximum labels, narrow and short screens, keyboard, zoom, forced colours, both themes and every error state. Art cannot overlap, take focus, receive clicks or replace trusted instructions. Framing remains blocked.                            |
| Anonymous reader or excessive traffic | Requests expose only the documented public projection and currently published assets. No filenames, user data, private settings, revision history, previews, redirects or arbitrary object lookup. Check decoding cost is paid on publish and ingestion, never per GET.    |
| Stale replica or failed commit        | Alternate backends between metadata and image requests. Check misses, conditional requests, fallback, reset, rollback and recovery. A failed transaction cannot publish cached data or a success event.                                                                    |

Record operation ID, time, actor and effective identity, target, replica, action, changed slot names, byte counts, old
and new revisions and outcome. Record denial and validation categories without echoing input. Emit success only after
commit. Correlate replication by revision and change ID without attributing a new human edit to the consumer. Check
trace and error output too. Existing tracing can include modification lists and metadata
(`server/lib/src/server/modify.rs:80`, `server/lib/src/repl/supplier.rs:339-341`). Exclude bodies, bytes, filenames,
free text, credentials and tokens. Keep the
[maintainer's security review](https://github.com/andrewreid/kanidm/blob/master/CONTRIBUTING.md#verification-and-review)
separate from implementation, with negative, audit, upgrade and restore evidence for each sensitive change.

## Delivery

Each step is a separate review. The first useful release includes steps 1–5 for the essentials. Do not release a
schema-only pilot build as a compatible peer.

1. **Schema and migration.** Add the optional field, protected list, access migration and version gate. Test a fresh
   domain, upgrade from patch 10 and earlier, repeated startup, deleted or customised profiles, inherited and delegated
   permissions and no default theme. Exercise mixed-build isolation and rollback on disposable copies.
2. **Storage and validation.** Add format 1, guarded mutation, snapshot reload and audit. Unit-test the limits,
   canonical encoding and contrast. Use the library's `#[qs_pair_test]` pattern
   (`server/lib/src/repl/tests.rs:2064-2079`) for refresh, incremental updates, concurrent replaces, equal timestamps,
   reset racing publish and unrelated email-login changes in both delivery orders. Compare bytes, revision and rendered
   metadata after convergence. Test failed commits, invalid ingestion, restart and backup/restore
   (`server/lib/src/server/atomicity_tests.rs:90-105`, `server/lib/src/be/mod.rs:2816`).
3. **HTTP API and CLI.** Add the actors, routes, typed client, OpenAPI, discovery and recovery commands. Extend
   `server/testkit/tests/testkit/session.rs:582-644`, `administration.rs:1206-1273` and `https_middleware.rs:97-162` in
   that directory. Test access, preconditions, redaction, all roles, public responses, headers and CLI round trips. The
   HTTP fixture starts a server (`server/testkit/src/lib.rs:80-148`). Use the library pair for controlled replication
   and rehearse two real processes behind a balancing proxy for HTTP failover.
4. **Client consumption.** Add optional site parsing, palette application, logo, sidebar mark, icons and fallbacks.
   Check both contrast failure examples, independent mark removal and the legacy white plate after reset. Use Vitest and
   Playwright with a slow, missing and malformed response, back navigation, a changed revision and login, recovery,
   OAuth2 and elevated sessions. Verify first paint, keyboard and screen reader output, no policy violations, no
   external fetches and no change on an unconfigured site.
5. **Settings and operator guide.** Extend `server/ui/e2e/kanidmd/settings.spec.ts:16-46` with allowed, delegated,
   denied and expired edits, preview, stale saves, import and reset. Document public exposure, limits, legacy behaviour,
   backup, rollout and CLI recovery in [Customising](../../customising.md) and
   [Server updates](../../server_updates.md). Rehearse recovery without the browser.
6. **Illustrated option.** Repeat the storage, API, client and editor reviews for format 2. Prove the larger budgets,
   fallback matrix, recovery confirmation, explicit sign-out and welcome panel with synthetic assets. Keep format 1
   usable. Defer this step if the artwork or accessible layout cannot meet the limits.

For implementation, start with `cargo fmt --all -- --check` and focused `cargo test --locked` runs for the library, core
and testkit, then `cargo build --locked --workspace` and applicable CI. Use `make build/web-client` and the
[client checks](https://github.com/andrewreid/kanidm/blob/f9912fc6f95647f84ee379d0e34e0953dcb063f5/server/ui/README.md#checks)
including `pnpm test:browser` and `pnpm test:kanidmd` in both UI roles. Check the book with `make doc/format`.

## Decisions for the owner

1. **First release.** Ship essentials, then the illustrated option. Shipping both together delays the first release for
   another image budget and responsive layout review.
2. **Name.** Use a short UI label with the domain display name as fallback. Reusing only the domain name saves a field
   but couples a visual edit to WebAuthn and credential presentation.
3. **Rights.** Approve the narrow addition for domain administrators. A new built-in publishing group would isolate the
   task but needs membership, management and migration policy. Keep `idm_admins` unchanged either way.
4. **Concurrent edits.** Accept whole-theme convergence with a local version check. Enforcing a single publisher
   prevents competing successful edits but requires routing, failover and a recovery procedure for its loss.
5. **Artwork.** Use a large logo, sidebar mark, shared icon and four illustration slots within 768 KiB. Separate tab
   art, dark variants or larger masters increase transfer, backup size and the number of previews.
6. **Layout.** Keep centred and one responsive split with a built-in paper option and two heading choices. Additional
   layouts, web fonts and textures each expand the accessibility, licensing and browser test work.
7. **Read-only replicas.** Explicitly refuse branding writes there. Following today's general role behaviour would save
   one check but allow a publish on a server operators may expect to serve reads only.
