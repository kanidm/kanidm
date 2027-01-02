# Customising

Kanidm supports customising various aspects such as the site display name, site image, and display names and images for
each application.

## Changing the site

### Updating the display Name

By default, the display name is `Kanidm <hostname>` which is visible when logged in. To modify the display name, run the
following

```bash
kanidm system domain set-displayname <new-display-name> -D admin
```

### Updating the site image

Similarly instead of the default Ferris the crab logo, the image on the signin page can be updated or reset with the
below commands. The image must satisfy the following conditions:

1. Maximum 1024 x 1024 pixels
2. Less than 256 KB
3. Is a supported image file type: png, jpg, gif, svg, webp

```bash
kanidm system domain set-image <file-path> [image-type] -D admin

kanidm system domain remove-image -D admin
```

## Branding the web client

Branding gives the web client your own colours, logos and pictures. It covers the sign-in pages, the menu and the
applications page. A server has one branding, which everybody sees in both the light and the dark theme. Without it,
Kanidm keeps its own look with the site display name and image above.

**Everything in the branding is public.** Anyone who can reach the server can read the colours and the greeting and
download every picture without signing in, including the pictures that only show after signing in. Don't use anything
that is confidential or that you aren't allowed to publish.

### Who can change it

Members of `domain_admins`, which include those of `system_admins`, can view, publish and reset the branding. Treat this
as control over what people see before they enter their password. Somebody who can publish can also put misleading words
in a picture, so check every picture yourself before you publish it, including those in a file that somebody gave you.

To let another group do only this, create an [access profile](access_control/intro.md) for it with:

- the domain as its target: `{"eq": ["uuid", "00000000-0000-0000-0000-ffffff000025"]}`
- search on `class`, `uuid` and `domain_ui_branding`
- modify, both present and removed, on `domain_ui_branding`

All three search attributes are necessary. The members can't change any other setting.

The web client only publishes or resets the branding that you have seen. If somebody else changed it meanwhile, it asks
you to load that first. Somebody who can remove `domain_ui_branding` can still reset it in any case
[from the command line](#recovery-without-the-web-client).

### Publishing

1. Sign in to the web client, select **Settings**, then **Set up the branding** or **Change the branding**.
2. Choose the colours, images and layout. The preview shows each page in both themes and both screen sizes. What you
   change is only a draft in this browser tab. Changing it sends nothing to the server, and it is gone once you leave
   the page.
3. Select **Publish**. Check the address of the server, what changes, and each page that looks different, then confirm.

People see it when they next load a page from the server that took the request. Other servers receive it through
replication and can show different branding for a while, as [described below](#several-servers). That can also be what
the page loads after you publish.

If the page says that the server didn't confirm your last request, it may have taken effect, or may still. Select
**Load** to read what the server that answers has, then decide again. That doesn't settle what became of your request,
so the page keeps saying that until you leave or reload it. Loading also comes first if the server had other branding
than the page, in which case your request changed nothing.

Your draft stays on the page until you discard or publish it, or leave the page. This is also so if you reset the
branding, or lose access. If the server has said that your account can't publish, or your session is read-only, the page
offers **Export draft** for a draft that it shows. It doesn't offer this only because editing has locked, or before the
server has said what you can do. While the page checks that again, the button stays as it was. If you can't view the
branding any more, the page hides your draft and shows it again once you can. Publishing replaces the whole branding
that the page loaded last, and not only what you changed. The server only does that if it still has just that branding
when it gets the request.

### Colours

Branding has either all three colours or none of them. They apply to the menu and to what is around the sign-in card.
Cards, buttons, links and warnings keep the colours of Kanidm, so that they stay readable.

| Colour     | Where it shows                        | Contrast with the background |
| ---------- | ------------------------------------- | ---------------------------- |
| Background | The menu, and around the sign-in card |                              |
| Text       | Names and icons in the menu           | At least 4.5 to 1            |
| Highlight  | The current page in the menu          | At least 4.5 to 1            |

### Images

| Image                 | Types       | Pixels                 | Most   |
| --------------------- | ----------- | ---------------------- | ------ |
| Logo                  | PNG         | At most 512 by 512     | 64 KB  |
| Small logo            | PNG         | Square, 32 to 256 wide | 32 KB  |
| Icon                  | PNG         | Exactly 180 by 180     | 32 KB  |
| Sign-in picture       | PNG or WebP | At most 1024 by 1024   | 256 KB |
| Small sign-in picture | PNG or WebP | At most 1024 by 1024   | 256 KB |
| Help picture          | PNG or WebP | At most 1024 by 1024   | 256 KB |
| Goodbye picture       | PNG or WebP | At most 1024 by 1024   | 256 KB |

All of them together can have at most 768 KB. Here 1 KB is 1024 bytes. SVG, JPEG and GIF files and pictures that move
are not accepted.

Large pictures usually only fit as WebP files, which have to be lossy and without metadata. For example, this prepares
one with `cwebp`, for a picture that is at least as wide as it is high:

```bash
cwebp -q 80 -resize 1024 0 -metadata none picture.png -o picture.webp
```

Transparent pictures work too, also with the compressed transparency that `cwebp` makes. Check the size of the result,
as it still has to fit in the limits above. If it doesn't, use a lower quality or a smaller width.

Kanidm removes metadata from PNG files, including colour profiles, so export them in sRGB. It keeps the rest of each
file, and everybody can download that, including pixels that are hidden by transparency and any unused bytes in the
image data. Remove what nobody should see in an image editor first, and don't only make it transparent.

### Layout and greeting

The sign-in form is either in the centre, or beside the sign-in picture while it asks for the username. Small screens
show the picture above the form if there is space for both, and no picture otherwise. The area behind the sign-in
picture is white or has a paper pattern.

The applications page can begin with a welcome card. It greets people by their name, unless you enter a greeting of at
most 64 characters. A greeting can have letters, numbers, spaces and `. , ! ? ' & ( ) : -`, but no links.

### What shows in place of an image

Every image is optional:

- **Logo**: the [site image](#updating-the-site-image), or Kanidm's logo if there is none. Those two are on a white
  background wherever the page has your colours.
- **Small logo**: the logo, or what shows in place of it.
- **Icon**: Kanidm's icon.
- **Sign-in, help and goodbye pictures**: the logo only.

The branding doesn't include the name of the site. Change that with [`set-displayname`](#updating-the-display-name),
which needs its own permission.

### Export and backup

**Export** saves the published branding with its pictures as one JSON file. To use it again, here or on another server,
select **Import**, check the preview and publish it. The same files work on the command line:

```bash
kanidm system domain branding export -D admin > branding.json

kanidm system domain branding import branding.json -D admin
```

`import` publishes at once, without a preview. It replaces all of the current branding.

The server keeps no earlier versions, so export the branding before you change or reset it. A
[backup of the database](backup_and_restore.md) includes the branding, and restoring it also brings back the branding of
that time.

### Several servers

The branding replicates to every server with the rest of the domain. Upgrade all of them before you publish, as
described in [Server updates](server_updates.md#114-pilot-patch-level-11). Until a server has received a change, it
shows the earlier branding.

The settings show the version on the server that answered, which is the start of its revision. To compare servers, read
the whole revision from each one directly, and not through the load balancer:

```bash
curl -s https://idm1.example.com/v1/site | jq -r .branding.revision
```

If this is `null`, that server shows no branding. If its web client says "You can't view the branding" even to members
of `domain_admins`, its [upgrade](server_updates.md#114-pilot-patch-level-11) may not be complete, for example because
it went back to patch level 10 after a full refresh from an older server.

### Recovery without the web client

If the branding makes the web client hard to use, or you can't open its settings, reset the branding from the command
line:

```bash
kanidm system domain branding reset -D admin
```

This brings back the look of Kanidm with the site display name and image, which it doesn't change. It doesn't ask for
confirmation, can't be undone, and removes the current branding even if somebody has just changed it. It also works if
the settings say that the branding can't be shown, which means that the server can't read what it has stored. Signing in
keeps working in that case. You can then import an export to publish it again.

## Changing a resource server

### Updating the display name

Each application can have its display name updated with the following

```bash
kanidm system oauth2 set-displayname <NAME> <displayname> -D idm_admin
```

### Updating the image

Each application can have its image updated or reset with the following commands. The image is subject to the same
restrictions as the site image above.

```bash
kanidm system oauth2 set-image <NAME> <file-path> [image-type] -D idm_admin

kanidm system oauth2 remove-image <NAME> -D idm_admin
```

## Custom CSS

Custom styles are not supported. Earlier versions loaded a file mounted at `/hpkg/override.css`. It no longer has any
effect, so you can remove the mount. Use the [branding](#branding-the-web-client) above to change the colours and
pictures.
