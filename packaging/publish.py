"""Main-only release planning and registry preflight. No uploads from this script."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from release import PACKAGE, TARGETS, archive_name

REPO = "sylin-org/koi"
SUMS = "CHECKSUMS.txt"
# Include every release target, including static i686 for Node ia32.
FILES = tuple(archive_name(PACKAGE["version"], t) for t in TARGETS)
CRATES = ("koi-roster", "koi-wire", "koi-daemon", "koi-k8s")
VERSION = PACKAGE["version"]
TAG = f"v{VERSION}"
NPM = Path("packaging/npm")
NAME = f"@{REPO}"


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def output(**values):
    lines = "".join(f"{k}={v}\n" for k, v in values.items())
    print(lines, end="")
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as out:
            out.write(lines)


def version_key(tag):
    n = r"(0|[1-9][0-9]*)"
    match = re.fullmatch(rf"v{n}\.{n}\.{n}(?:-rc\.([1-9][0-9]*))?", tag)
    if not match:
        raise ValueError(f"Unsupported release tag {tag!r}")
    major, minor, patch, rc = match.groups()
    return int(major), int(minor), int(patch), rc is None, int(rc or 0)


def plan():
    if os.environ.get("GITHUB_REF") != "refs/heads/main" or os.environ["GITHUB_REPOSITORY"] != REPO:
        raise ValueError("Production publication requires the upstream main branch")
    head = command("git", "rev-parse", "HEAD")
    if head != os.environ["GITHUB_SHA"] or head != command("git", "rev-parse", "origin/main"):
        raise ValueError("Refusing a stale release commit")
    key = version_key(TAG)
    tags = command("git", "tag", "--list", "v*").splitlines()
    if any(version_key(t) > key for t in tags if re.fullmatch(r"v\d+\.\d+\.\d+(-rc\.\d+)?", t)):
        raise ValueError("Refusing version rollback")
    native = TAG not in tags
    revision = head if native else command("git", "rev-list", "-n", "1", TAG)
    subprocess.run(["git", "merge-base", "--is-ancestor", revision, head], check=True)
    active = revision == head
    if not native and active:
        check_release(revision)
    output(tag=TAG, version=VERSION, revision=revision, native=str(native).lower(),
           active=str(active).lower(), channel="next" if "-" in VERSION else "latest")


def check_release(revision=None):
    revision = revision or os.environ["RELEASE_REVISION"]
    actual = command("gh", "api", f"repos/{REPO}/commits/{TAG}", "--jq", ".sha")
    if actual != revision:
        raise ValueError("Remote release tag changed")
    release = json.loads(command("gh", "api", f"repos/{REPO}/releases/tags/{TAG}"))
    if release["draft"] or release["tag_name"] != TAG or release["prerelease"] != ("-" in VERSION):
        raise ValueError("Release is not public or has the wrong channel")
    assets = {a["name"]: a["digest"] for a in release["assets"]}
    data = subprocess.check_output(["gh", "release", "download", TAG, "-R", REPO,
                                    "--pattern", SUMS, "--output", "-"])
    if assets[SUMS] != "sha256:" + hashlib.sha256(data).hexdigest():
        raise ValueError("Release checksum manifest digest mismatch")
    return verified_pins(data.decode("utf8"), assets)


def verified_pins(sums, assets):
    entries = {}
    for line in sums.splitlines():
        digest, name = line.split()
        if name in entries or not re.fullmatch("[0-9a-f]{64}", digest) or assets[name] != "sha256:" + digest:
            raise ValueError(f"Invalid or duplicate release checksum for {name}")
        entries[name] = digest
    return {name: entries[name] for name in sorted(FILES)}


def fetch_text(url):
    request = Request(url, headers={"User-Agent": f"release-check (https://github.com/{REPO})"})
    try:
        with urlopen(request, timeout=30) as response:
            return response.read().decode("utf8")
    except HTTPError as e:
        if e.code != 404:
            raise
        return None


def registry(url):
    text = fetch_text(url)
    return None if text is None else json.loads(text)


def npm():
    pkg_path = NPM / "package.json"
    pkg = json.loads(pkg_path.read_text(encoding="utf8"))
    if pkg["name"] != NAME or pkg["repository"]["url"] != f"git+https://github.com/{REPO}.git":
        raise ValueError("Unexpected npm package identity")
    pins = check_release()
    manifest = {"version": VERSION, "algorithm": "sha256", "archives": pins}
    pin_path = NPM / "checksums.json"
    pkg["version"] = VERSION
    for path, obj in [(pkg_path, pkg), (pin_path, manifest)]:
        path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    info = registry("https://registry.npmjs.org/" + NAME.replace("/", "%2f"))
    if info is not None and info["repository"]["url"] != pkg["repository"]["url"]:
        raise ValueError("Registry package points at a different repository")
    published = info is not None and VERSION in info["versions"]
    channel = "next" if "-" in VERSION else "latest"
    if not published and info is not None:
        current = info.get("dist-tags", {}).get(channel)
        if current and version_key(f"v{current}") > version_key(TAG):
            raise ValueError(
                f"Refusing to move npm {channel!r} tag backward from {current} to {VERSION}"
            )
    output(pending=str(not published).lower())


def cargo():
    pending = []
    new = []
    for name in CRATES:
        time.sleep(1.1)
        info = registry(f"https://crates.io/api/v1/crates/{name}")
        if info is None:
            new.append(name)
        else:
            if info["crate"]["repository"] != "https://github.com/" + REPO:
                raise ValueError(f"Unexpected repository for {name}")
            existing = next((v for v in info["versions"] if v["num"] == VERSION), None)
            if existing:
                if existing["yanked"]:
                    raise ValueError(f"{name} {VERSION} is yanked")
                continue
        pending.append(name)
    output(pending=" ".join(pending), new=" ".join(new))


def sparse_index_url(name):
    lower = name.lower()
    if len(lower) == 1:
        prefix = "1"
    elif len(lower) == 2:
        prefix = "2"
    elif len(lower) == 3:
        prefix = f"3/{lower[0]}"
    else:
        prefix = f"{lower[:2]}/{lower[2:4]}"
    return f"https://index.crates.io/{prefix}/{lower}"


def wait_cargo(name=None, attempts=24, delay=5):
    name = name or sys.argv[2]
    url = sparse_index_url(name)
    for attempt in range(attempts):
        text = fetch_text(url)
        if text is not None:
            for line in text.splitlines():
                if not line.strip():
                    continue
                entry = json.loads(line)
                if entry.get("vers") == VERSION:
                    if entry.get("yanked"):
                        raise ValueError(f"{name} {VERSION} is yanked in crates.io index")
                    return
        if attempt + 1 < attempts:
            time.sleep(delay)
    raise TimeoutError(f"Timed out waiting for {name} {VERSION} in crates.io sparse index")


if __name__ == "__main__":
    {
        "plan": plan,
        "check": check_release,
        "npm": npm,
        "cargo": cargo,
        "wait-cargo": wait_cargo,
    }[sys.argv[1]]()
