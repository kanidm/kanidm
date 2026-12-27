# Packages

This chapter presents the alternative packages and how to build your own.

To ease packaging for your distribution, the `Makefile` has targets for sets of binary outputs.

| Target                 | Description                 |
| ---------------------- | --------------------------- |
| `release/kanidm`       | Kanidm's CLI                |
| `release/kanidmd`      | The server daemon           |
| `release/kanidm-ssh`   | SSH-related utilities       |
| `release/kanidm-unixd` | UNIX tools, PAM/NSS modules |
| `build/web-client`     | The web client              |

A package of the server also needs the contents of `server/core/static`, installed at the `server_ui_pkg_path` of its
[build profile](../developers/readme.md#build-profiles). Run `make build/web-client` before collecting them, because
Cargo does not build the web client. This needs [pnpm](https://pnpm.io/installation), and writes to
`server/core/static/web-client`. Keep its `licenses` directory, which has the notices that must accompany the client.
Unless its role is `WriteReplicaNoUI`, a server without the client refuses to start.

## Community Packages

There are several community maintained packages that you may use in your system. However, they are not officially
supported and may not function identically.

- [Alpine Linux](https://pkgs.alpinelinux.org/packages?name=kanidm%2A)
- [Arch Linux](https://aur.archlinux.org/packages?O=0&K=kanidm)
- [Debian / Ubuntu](debian_ubuntu_packaging.md)
- [NixOS](https://search.nixos.org/packages?sort=relevance&type=packages&query=kanidm)
- [OpenSUSE](https://software.opensuse.org/search?baseproject=ALL&q=kanidm)
