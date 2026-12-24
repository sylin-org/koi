"""Exercise the whole seven-target assembly in a temporary directory."""
import json
from pathlib import Path
import subprocess
import sys
import tomllib
import tarfile
import tempfile
from unittest import TestCase, main
from unittest.mock import patch
import zipfile

import release as r


def metadata():
    names = [*r.PROGRAMS, "runtime", "tests-only"]
    edges = [{"pkg": key, "dep_kinds": [{"kind": kind}]}
             for key, kind in [("runtime", None), ("tests-only", "dev")]]
    return {"workspace_members": r.PROGRAMS,
            "packages": [{"id": name, "name": name, "version": "1.2.3"} for name in names],
            "resolve": {"nodes": [{"id": key, "deps": edges if key in r.PROGRAMS else []}
                                  for key in names]}}


class Release(TestCase):
    def test_release_tag(self):
        with patch.dict(r.PACKAGE, version="1.2.3"):
            r.check_tag("v1.2.3")
            for tag in ["v1.2.4", "v1.2.3-rc.1", "v1.2.3/other", "1.2.3"]:
                with self.assertRaises(ValueError):
                    r.check_tag(tag)

    def test_rehearsal_cannot_authorize_a_tag(self):
        dry = "v0.0.0-dryrun"
        with patch.dict(r.PACKAGE, version="1.2.3"):
            r.check_tag(dry, dry_run=True)
            for tag in ("v1.2.3", "dev", "v0.0.0-dryrun/extra"):
                with self.assertRaises(ValueError):
                    r.check_tag(tag, dry_run=True)
            with self.assertRaises(ValueError):
                r.check_tag(dry)
        for flag, tag, succeeds in [([], dry, False), (["--dry-run"], dry, True),
                                    (["--dry-run"], "dev", False)]:
            proc = subprocess.run([sys.executable, "-B", r.__file__, "check", tag, *flag],
                                  capture_output=True)
            self.assertEqual(proc.returncode == 0, succeeds)

    def test_native_package_inputs(self):
        for name in r.PROGRAMS:
            manifest = r.ROOT / "crates" / name / "Cargo.toml"
            meta = tomllib.loads(manifest.read_text(encoding="utf8"))["package"]["metadata"]
            rpm = meta["generate-rpm"]["assets"]
            self.assertEqual(rpm[0]["source"], f"target/release/{name}")
            for item in rpm[1:]:
                self.assertTrue((r.ROOT / item["source"]).is_file())
            for source, _, _ in meta["deb"]["assets"][1:]:
                self.assertTrue((manifest.parent / source).is_file())

    def test_dry_run_assets(self):
        self._assets("0.0.0-dryrun")

    def test_all_assets(self):
        self._assets("1.2.3")

    def _assets(self, version):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder)
            out = src / "dist"
            with self.assertRaises(ValueError):
                r.bundle(r.WINDOWS, src, metadata(), out, version)
            for name in r.PROGRAMS:
                for suffix in ["", ".exe"]:
                    (src / (name + suffix)).write_bytes(name.encode())
            for target in r.TARGETS:
                r.bundle(target, src, metadata(), out, version)
                bom = json.loads((out / f"koi-{version}-{target}.cdx.json").read_bytes())
                self.assertEqual(bom["bomFormat"], "CycloneDX")
                self.assertEqual({c["name"] for c in bom["components"]}, {*r.PROGRAMS, "runtime"})
                for item in bom["components"]:
                    if item["type"] == "application":
                        self.assertEqual(item["hashes"][0]["content"], r.digest(src / item["name"]))
                path = out / r.archive_name(version, target)
                if target == r.WINDOWS:
                    with zipfile.ZipFile(path) as z:
                        for name in r.PROGRAMS:
                            self.assertEqual(z.read(name + ".exe"), name.encode())
                else:
                    with tarfile.open(path) as tar:
                        for name in r.PROGRAMS:
                            self.assertEqual(tar.getmember(name).mode, 0o755)
                            self.assertEqual(tar.extractfile(name).read(), name.encode())
            with self.assertRaises(ValueError):
                r.assemble(out, version)
            for target in r.LINUX:
                for name in r.PROGRAMS:
                    for ext in ("deb", "rpm"):
                        (out / f"{name}-{version}-{target}.{ext}").write_bytes(b"package")
            package = next(out.glob("*.deb"))
            package.write_bytes(b"")
            with self.assertRaises(ValueError):
                r.assemble(out, version)
            package.write_bytes(b"package")
            r.assemble(out, version)
            win = r.digest(out / r.archive_name(version, r.WINDOWS))
            scoop = json.loads((out / "koi.json").read_bytes())
            self.assertEqual("example.invalid" in json.dumps(scoop), version == "0.0.0-dryrun")
            self.assertEqual(scoop["architecture"]["64bit"]["hash"], win)
            self.assertIn(win, (out / "Sylin.Koi.yaml").read_text())
            for target in r.MACS:
                self.assertIn(r.digest(out / r.archive_name(version, target)), (out / "koi.rb").read_text())
            lines = (out / "CHECKSUMS.txt").read_text().splitlines()
            self.assertEqual(len(lines), len(list(out.iterdir())) - 1)
            for line in lines:
                digest, name = line.split("  ")
                self.assertEqual(digest, r.digest(out / name))

    def test_signing_hook_syntax(self):
        if Path("/bin/bash").exists():
            subprocess.run(["/bin/bash", "-n", r.TEMPLATES / "sign-macos.sh"], check=True)


if __name__ == "__main__":
    main()
