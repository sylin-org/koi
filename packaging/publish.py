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
BOOTSTRAP = ("v2.2.0", "527c2b455ed8bbf8ff5fd19367f3c85da1eada00")
SUMS = "CHECKSUMS.txt"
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
    # Older releases predate automated registry publication. Only backfill known sources.
    bootstrap = (TAG, revision) == BOOTSTRAP
    if bootstrap and revision != head:
        # Revisit old assets only when the publication machinery is introduced or fixed.
        bootstrap = bool(command("git", "diff", "--name-only", "HEAD^1", "HEAD",
                                 "--", "packaging", ".github/workflows/release.yml"))
    active = revision == head or bootstrap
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


def registry(url):
    request = Request(url, headers={"User-Agent": f"release-check (https://github.com/{REPO})"})
    try:
        with urlopen(request, timeout=30) as response:
            return json.load(response)
    except HTTPError as e:
        if e.code != 404:
            raise
        return None


def npm():
    pkg_path = NPM / "package.json"
    pkg = json.loads(pkg_path.read_text(encoding="utf8"))
    if pkg["name"] != NAME or pkg["repository"]["url"] != f"git+https://github.com/{REPO}.git":
        raise ValueError("Unexpected npm package identity")
    pins = check_release()
    manifest = {"version": VERSION, "algorithm": "sha256", "archives": pins}
    pin_path = NPM / "checksums.json"
    if TAG == BOOTSTRAP[0] and json.loads(pin_path.read_text(encoding="utf8")) != manifest:
        raise ValueError("Previously reviewed release pins changed")
    pkg["version"] = VERSION
    for path, obj in [(pkg_path, pkg), (pin_path, manifest)]:
        path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    info = registry("https://registry.npmjs.org/" + NAME.replace("/", "%2f"))
    if info is not None and info["repository"]["url"] != pkg["repository"]["url"]:
        raise ValueError("Registry package points at a different repository")
    published = info is not None and VERSION in info["versions"]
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


if __name__ == "__main__":
    {"plan": plan, "check": check_release, "npm": npm, "cargo": cargo}[sys.argv[1]]()
