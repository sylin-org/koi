"""Build offline release assets from two locally built programs and locked Cargo metadata."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import time
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "packaging"
PROGRAMS = ("koi", "koi-k8s")
PACKAGE_FOR_PROGRAM = {"koi": "koi-daemon", "koi-k8s": "koi-k8s"}
PROGRAM_FOR_PACKAGE = {pkg: prog for prog, pkg in PACKAGE_FOR_PROGRAM.items()}
NATIVE_PACKAGES = ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")
FREEBSD = "x86_64-unknown-freebsd"
MACS = ("x86_64-apple-darwin", "aarch64-apple-darwin")
WINDOWS = "x86_64-pc-windows-msvc"
TARGETS = (*NATIVE_PACKAGES, "i686-unknown-linux-musl", FREEBSD, *MACS, WINDOWS)
PACKAGE = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]
# Earliest timestamp representable in both POSIX tar/gzip and DOS ZIP headers (1980-01-01T00:00:00Z).
DEFAULT_EPOCH = 315_532_800


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, value):
    if not isinstance(value, str):
        value = json.dumps(value, indent=2, sort_keys=True) + "\n"
    path.write_text(value, encoding="utf-8", newline="\n")


def resolve_epoch(epoch=None):
    raw = os.environ.get("SOURCE_DATE_EPOCH") if epoch is None else str(epoch)
    if raw is None or raw == "":
        return DEFAULT_EPOCH
    if not re.fullmatch(r"[0-9]+", raw):
        raise ValueError("SOURCE_DATE_EPOCH must be a non-negative integer")
    return int(raw)


DRY_TAG = "v0.0.0-dryrun"


def check_tag(tag, *, dry_run=False):
    if dry_run:
        if tag != DRY_TAG:
            raise ValueError("Rehearsal requires the synthetic dry-run tag")
        return
    number = r"(?:0|[1-9][0-9]*)"
    pattern = rf"v{number}\.{number}\.{number}(?:-rc\.[1-9][0-9]*)?"
    if not re.fullmatch(pattern, tag) or tag != "v" + PACKAGE["version"]:
        raise ValueError("Use vX.Y.Z or vX.Y.Z-rc.N matching workspace.package.version")


def native_version(tag, *, dry_run=False):
    check_tag(tag, dry_run=dry_run)
    # Test a real upgrade from the previous generation without impersonating
    # the RC. dpkg and RPM both sort '~' before the corresponding release.
    value = PACKAGE["version"].replace("-", "~")
    if not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+(?:~(?:rc|dev)[.][0-9]+)?", value):
        raise ValueError("Unsupported native package version")
    return value + ("~dryrun" if dry_run else "")


def sbom(metadata, version, target, programs):
    """One CycloneDX document per target. Drop dev-only edges and all filesystem paths."""
    packages = {p["id"]: p for p in metadata["packages"]}
    roots = [p for p in metadata["workspace_members"] if packages[p]["name"] in PROGRAM_FOR_PACKAGE]
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf8"))
    sums = {(p["name"], p["version"]): p["checksum"] for p in lock["package"] if "checksum" in p}
    if {PROGRAM_FOR_PACKAGE[packages[key]["name"]] for key in roots} != set(PROGRAMS):
        raise ValueError("Both binary packages must be present")

    def ref(key):
        p = packages[key]
        return f"pkg:cargo/{p['name']}@{p['version']}"

    pending = set(roots)
    components, graph = {}, {}
    while pending:
        key = pending.pop()
        if key in components:
            continue
        p = packages[key]
        name = p["name"]
        item = {"name": name, "version": p["version"], "bom-ref": ref(key), "purl": ref(key),
                "type": "application" if key in roots else "library"}
        if p.get("license"):
            item["licenses"] = [{"license": {"name": p["license"]}}]
        if key in roots:
            checksum = digest(programs[PROGRAM_FOR_PACKAGE[name]])
        else:
            checksum = sums.get((name, p["version"]))
        if checksum:
            item["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        components[key] = item
        children = {edge["pkg"] for edge in nodes[key]["deps"]
                    if any(k["kind"] != "dev" for k in edge["dep_kinds"])}
        graph[ref(key)] = sorted(map(ref, children))
        pending.update(children)

    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": "koi-" + target,
                                       "version": version, "bom-ref": target}},
            "components": [components[k] for k in sorted(components, key=ref)],
            "dependencies": [{"ref": target, "dependsOn": sorted(map(ref, roots))}] +
                            [{"ref": k, "dependsOn": v} for k, v in sorted(graph.items())]}


def archive_name(version, target):
    return f"koi-{version}-{target}" + (".zip" if target == WINDOWS else ".tar.gz")


def bundle(target, binaries, metadata, out, version, *, epoch=None, root=ROOT):
    if target not in TARGETS:
        raise ValueError(target)
    ts = resolve_epoch(epoch)
    out.mkdir(exist_ok=True, parents=True)
    programs = {name: binaries / (name + (".exe" if target == WINDOWS else "")) for name in PROGRAMS}
    if any(not f.is_file() or f.stat().st_size == 0 for f in programs.values()):
        raise ValueError("Missing or empty distribution program")
    program_set = set(programs.values())
    docs = [root / "LICENSE-MIT", root / "LICENSE-APACHE", root / "README.md",
            root / "SECURITY.md", root / "docs" / "GETTING-STARTED.md",
            root / "docs" / "MIGRATION.md", root / "docs" / "OPERATIONS.md",
            root / "CHANGELOG.md"]
    files = [*programs.values(), *docs]
    entries = []
    for f in files:
        is_prog = f in program_set
        data = f.read_bytes() if is_prog else f.read_bytes().replace(b"\r\n", b"\n")
        mode = 0o755 if is_prog else 0o644
        entries.append((f.name, data, mode))

    archive = out / archive_name(version, target)
    if target == WINDOWS:
        zip_dt = time.gmtime(max(ts, DEFAULT_EPOCH))[:6]
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for name, data, mode in entries:
                info = zipfile.ZipInfo(filename=name, date_time=zip_dt)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = ((0o100000 | mode) & 0xFFFF) << 16
                z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        with zipfile.ZipFile(archive) as z:
            for file in programs.values():
                if z.read(file.name) != file.read_bytes():
                    raise ValueError(f"Packaged program differs from {file.name}")
    else:
        with archive.open("wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=ts) as gz:
                with tarfile.open(mode="w", fileobj=gz, format=tarfile.USTAR_FORMAT) as tar:
                    for name, data, mode in entries:
                        info = tarfile.TarInfo(name=name)
                        info.size = len(data)
                        info.mtime = ts
                        info.uid = info.gid = 0
                        info.uname = info.gname = ""
                        info.type = tarfile.REGTYPE
                        info.mode = mode
                        tar.addfile(info, io.BytesIO(data))
    write(out / f"koi-{version}-{target}.cdx.json", sbom(metadata, version, target, programs))


def assemble(out, version):
    base = f"{PACKAGE['repository']}/releases/download/v{version}/"
    if version == DRY_TAG[1:]:
        base = "https://example.invalid/koi/rehearsal/"
    values = {"VERSION": version}
    expected = set()
    for target in TARGETS:
        archive = out / archive_name(version, target)
        if archive.stat().st_size == 0:
            raise ValueError("Empty archive")
        expected.update([archive.name, f"koi-{version}-{target}.cdx.json"])
        if target in NATIVE_PACKAGES:
            for name in PROGRAMS:
                for ext in ["rpm", "deb"]:
                    expected.add(f"{name}-{version}-{target}.{ext}")
    if {p.name for p in out.iterdir()} != expected:
        raise ValueError("Unexpected or missing release assets")
    if any(not p.is_file() or p.stat().st_size == 0 for p in out.iterdir()):
        raise ValueError("Empty or non-file release asset")
    for key, target in zip(("INTEL", "ARM", "WIN"), (*MACS, WINDOWS), strict=True):
        archive = out / archive_name(version, target)
        values[key + "_SHA256"] = digest(archive)
        values[key + "_URL"] = base + archive.name
    for template in sorted(TEMPLATES.glob("*.in")):
        body = template.read_text(encoding="utf8")
        body = re.sub(r"@([A-Z0-9_]+)@", lambda m: values[m[1]], body)
        write(out / template.stem, body)
    sums = "".join(f"{digest(p)}  {p.name}\n" for p in sorted(out.iterdir()))
    write(out / "CHECKSUMS.txt", sums)


if __name__ == "__main__":
    command, tag, *args = sys.argv[1:]
    dry = args[-1:] == ["--dry-run"]
    if dry:
        args.pop()
    check_tag(tag, dry_run=dry)
    if command == "native-version":
        # '~' sorts before the final release in both dpkg and RPM.
        print(native_version(tag, dry_run=dry))
    elif command == "bundle":
        triple, directory, metadata_file, output = args
        bundle(triple, Path(directory), json.loads(Path(metadata_file).read_bytes()), Path(output), tag[1:])
    elif command == "assemble":
        output, = args
        assemble(Path(output), tag[1:])
    elif command != "check" or args:
        raise ValueError(command)
