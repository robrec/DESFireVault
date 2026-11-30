#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Software bill of materials (CycloneDX 1.5, JSON) of DESFireVault.

Lists what goes into the two programs `desfirevault` (CLI) and
`desfirevault-gui`: every Rust crate compiled into them, with version,
licence, SHA-256 from Cargo.lock and the dependency graph, plus the system
packages the RPM requires at run time (Qt, Kirigami, ...; their versions
come from Fedora).

Only Python's standard library and `cargo metadata` - nothing to install.
The output is deterministic (no generation time, serial number derived
from version and Cargo.lock), so the file in git can be checked:

    scripts/sbom.py            write sbom/desfirevault.cdx.json
    scripts/sbom.py --check    exit 1 if that file is not up to date
    scripts/sbom.py -o FILE    write elsewhere ("-" = stdout)

Build-only crates (build scripts, code generators) are listed with scope
"excluded": they run while building but are not in the programs.
Development-only crates (tests, examples) are left out.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "sbom" / "desfirevault.cdx.json"
PROGRAMS = ("desfirevault", "desfirevault-gui")
# The RPM is built for these; listing both keeps the SBOM independent of
# the machine that writes it.
PLATFORMS = ("aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu")
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# No URL of our own git server: the SBOM goes into the repository, the
# releases and the GitHub copy, and the server stays internal. Our own
# crates are identified by their purl and the "own code" property.
SERIAL_NAMESPACE = "DESFireVault SBOM"


def metadata():
    cmd = ["cargo", "metadata", "--format-version", "1", "--locked"]
    for p in PLATFORMS:
        cmd += ["--filter-platform", p]
    return json.loads(subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True).stdout)


def purl(pkg):
    if pkg["source"] == CRATES_IO or pkg["source"] is None:
        return f"pkg:cargo/{pkg['name']}@{pkg['version']}"
    return f"pkg:cargo/{pkg['name']}@{pkg['version']}?repository_url={pkg['source']}"


def rpm_requires():
    """Run-time Requires of the RPM spec (name only; the version is Fedora's)."""
    names = []
    for line in (ROOT / "packaging" / "desfirevault.spec").read_text().splitlines():
        m = re.match(r"Requires:\s*(\S+)", line)
        if m and m.group(1) not in names:
            names.append(m.group(1))
    return names


def build():
    meta = metadata()
    lock_text = (ROOT / "Cargo.lock").read_text()
    checksums = {
        (p["name"], p["version"]): p.get("checksum")
        for p in tomllib.loads(lock_text).get("package", [])
    }
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    workspace = set(meta["workspace_members"])
    roots = [i for i in workspace if pkgs[i]["name"] in PROGRAMS]
    version = pkgs[roots[0]]["version"]

    # Walk from the programs: normal dependencies are in the programs,
    # build dependencies only run while building. Dev dependencies are skipped.
    shipped, build_only, edges = set(), set(), {}
    stack = [(r, True) for r in roots]
    while stack:
        nid, normal = stack.pop()
        target = shipped if normal else build_only
        if nid in target:
            continue
        target.add(nid)
        deps = []
        for d in nodes[nid]["deps"]:
            kinds = {k["kind"] for k in d["dep_kinds"]}
            if None in kinds:
                deps.append(d["pkg"])
                stack.append((d["pkg"], normal))
            elif "build" in kinds:
                deps.append(d["pkg"])
                stack.append((d["pkg"], False))
        edges[nid] = sorted(set(deps))
    build_only -= shipped

    def component(nid):
        p = pkgs[nid]
        c = {
            "type": "application" if p["name"] in PROGRAMS else "library",
            "bom-ref": purl(p),
            "name": p["name"],
            "version": p["version"],
            "purl": purl(p),
        }
        if p.get("description"):
            c["description"] = " ".join(p["description"].split())
        if p.get("license"):
            # Old crates write "MIT/Apache-2.0"; SPDX says "MIT OR Apache-2.0".
            lic = re.sub(r"\s*/\s*", " OR ", p["license"])
            c["licenses"] = [{"expression": lic}]
        sha = checksums.get((p["name"], p["version"]))
        if sha:
            c["hashes"] = [{"alg": "SHA-256", "content": sha}]
        refs = []
        if p.get("repository"):
            refs.append({"type": "vcs", "url": p["repository"]})
        if p.get("homepage"):
            refs.append({"type": "website", "url": p["homepage"]})
        if nid in workspace:
            refs = []
        if refs:
            c["externalReferences"] = refs
        c["scope"] = "required" if nid in shipped else "excluded"
        if nid in workspace:
            c["properties"] = [{"name": "desfirevault:part", "value": "own code (this repository)"}]
        return c

    ids = sorted(shipped | build_only, key=lambda i: (pkgs[i]["name"], pkgs[i]["version"]))
    components = [component(i) for i in ids]
    system = [
        {
            "type": "library",
            "bom-ref": f"pkg:rpm/fedora/{name}",
            "name": name,
            "purl": f"pkg:rpm/fedora/{name}",
            "scope": "required",
            "properties": [{"name": "desfirevault:part", "value": "RPM run-time requirement (version from Fedora)"}],
        }
        for name in rpm_requires()
    ]
    app_ref = f"pkg:generic/desfirevault@{version}"
    dependencies = [{"ref": app_ref, "dependsOn": sorted(purl(pkgs[r]) for r in roots) + [s["bom-ref"] for s in system]}]
    dependencies += [
        {"ref": purl(pkgs[i]), "dependsOn": sorted({purl(pkgs[d]) for d in edges.get(i, [])})}
        for i in ids
    ]
    serial = uuid.uuid5(
        uuid.NAMESPACE_OID,
        f"{SERIAL_NAMESPACE}#{version}#{hashlib.sha256(lock_text.encode()).hexdigest()}",
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "scripts/sbom.py"}]},
            "component": {
                "type": "application",
                "bom-ref": app_ref,
                "name": "DESFireVault",
                "version": version,
                "purl": app_ref,
                "description": "Secrets encrypted on MIFARE DESFire cards and implants (CLI and KDE app)",
                "licenses": [{"expression": "GPL-3.0-or-later"}],
            },
        },
        "components": components + system,
        "dependencies": dependencies,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("-o", "--output", default=str(OUT))
    ap.add_argument("--check", action="store_true", help="fail if the file is not up to date")
    args = ap.parse_args()
    text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    out = Path(args.output)
    if args.check:
        if not out.exists() or out.read_text() != text:
            print(f"{out} is not up to date - run scripts/sbom.py and commit it", file=sys.stderr)
            return 1
        print(f"{out} is up to date")
        return 0
    if args.output == "-":
        sys.stdout.write(text)
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        n = sum(1 for c in json.loads(text)["components"])
        print(f"wrote {out} ({n} components)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
