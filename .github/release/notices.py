"""Preserve locked Rust package licence metadata and bundled notices."""

import json
from pathlib import Path
import shutil
import sys


metadata = json.loads(Path(sys.argv[1]).read_text())
output = Path(sys.argv[2])
inventory = []
notice_prefixes = ("LICENSE", "LICENCE", "NOTICE", "COPYING", "COPYRIGHT")
for package in metadata["packages"]:
    if not package["source"]:
        continue
    name = f"{package['name']}-{package['version']}"
    source = Path(package["manifest_path"]).resolve().parent
    destination = output / "rust" / name
    inventory.append({key: package[key] for key in ("name", "version", "source", "license", "repository")})

    files = {item for item in source.iterdir() if item.name.upper().startswith(notice_prefixes)}
    if license_file := package.get("license_file"):
        files.add(source / license_file)

    for item in sorted(files):
        if item.is_symlink() or not item.is_file() or not item.resolve().is_relative_to(source):
            continue
        copy = destination / item.resolve().relative_to(source)
        copy.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(item, copy)

(output / "workspace-dependencies.json").write_text(json.dumps(inventory, indent=2) + "\n")
