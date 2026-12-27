"""Select the exact build commit. Only release builds may create a version branch."""

import os
import re
import subprocess
import sys
import tomllib


def git(*args, data=None):
    return subprocess.check_output(["git", *args], input=data, text=True).strip()


def select(commit):
    if not re.fullmatch(r"[0-9a-fA-F]{8,40}", commit):
        sys.exit("Supply a commit SHA or leave the field blank.")
    matches = git("rev-parse", "--disambiguate=" + commit.lower()).splitlines()
    if len(matches) != 1 or git("cat-file", "-t", matches[0]) != "commit":
        sys.exit("Commit is unknown or ambiguous. Use a full SHA from this repository.")
    source = matches[0]
    if not git(
        "for-each-ref",
        "--contains",
        source,
        "--count=1",
        "refs/remotes/origin",
        "refs/tags",
    ):
        sys.exit("Commit must be reachable from a branch or tag in this repository.")
    if not git("ls-tree", source, "--", "server/ui/package.json"):
        sys.exit("The selected source predates the packaged web client.")
    return source


def version_tree(base, version):
    # Work on Git objects only. Never run the chosen source in a job with write access.
    manifest = git("show", base + ":Cargo.toml") + "\n"
    lock = git("show", base + ":Cargo.lock") + "\n"
    old = tomllib.loads(manifest)["workspace"]["package"]["version"]
    if old == version:
        return git("rev-parse", base + "^{tree}")
    manifest = manifest.replace(f'version = "{old}"', f'version = "{version}"', 1)
    manifest = manifest.replace(f'version = "={old}"', f'version = "={version}"')
    # Only local workspace packages may change. Reject wider lockfile edits.
    expected = tomllib.loads(lock)
    for package in expected["package"]:
        if "source" not in package and package["version"] == old:
            package["version"] = version
    lock = lock.replace(f'version = "{old}"', f'version = "{version}"')
    if (
        tomllib.loads(lock) != expected
        or tomllib.loads(manifest)["workspace"]["package"]["version"] != version
    ):
        sys.exit(
            "Version change would affect other packages. Prepare the version in a reviewed commit."
        )
    git("read-tree", base)
    for name, contents in [("Cargo.toml", manifest), ("Cargo.lock", lock)]:
        oid = git("hash-object", "-w", "--stdin", data=contents)
        git("update-index", "--add", "--cacheinfo", f"100644,{oid},{name}")
    return git("write-tree")


def prepare(base, version, upstream):
    number = r"(?:0|[1-9][0-9]*)"
    if len(version) > 100 or not re.fullmatch(
        rf"{number}\.{number}\.{number}(?:-rc\.{number})?", version
    ):
        sys.exit("Use a release version such as 1.14.0 or 1.14.0-rc.3.")
    if not os.environ["NOTES"].strip():
        sys.exit("Operator release notes are required.")
    if not re.fullmatch(r"[0-9a-f]{40}", upstream):
        sys.exit("Provide the full upstream commit SHA.")
    git("merge-base", "--is-ancestor", upstream, base)
    git("merge-base", "--is-ancestor", base, os.environ["GITHUB_SHA"])
    tag = "v" + version
    if git("tag", "--list", tag):
        sys.exit("This release tag already exists.")
    tree = version_tree(base, version)
    if tree == git("rev-parse", base + "^{tree}"):
        return base

    branch = "release/" + tag
    # A retry must use the exact same source, including the commit ID in the binaries.
    previous = git(
        "for-each-ref", "--format=%(objectname)", "refs/remotes/origin/" + branch
    )
    if previous:
        if git("show", "-s", "--format=%P %T", previous) != f"{base} {tree}":
            sys.exit("Release branch already exists with different sources.")
        return previous

    source = git(
        "-c",
        "user.name=github-actions[bot]",
        "-c",
        "user.email=41898282+github-actions[bot]@users.noreply.github.com",
        "commit-tree",
        tree,
        "-p",
        base,
        "-m",
        "Prepare Kanidm " + tag,
    )
    # A race with another creator must fail, even for a fast-forward.
    ref = "refs/heads/" + branch
    git("push", "--force-with-lease=" + ref + ":", "origin", source + ":" + ref)
    return source


if __name__ == "__main__":
    base = select(os.environ["COMMIT"] or os.environ["GITHUB_SHA"])
    source = base
    if sys.argv[1] == "release":
        source = prepare(base, os.environ["VERSION"], os.environ["UPSTREAM"])
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print(f"base={base}\nsource={source}", file=output)
    print(f"Selected {base}, building {source}")
