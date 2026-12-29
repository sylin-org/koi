"""Exercise the whole eight-target assembly in a temporary directory."""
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
import shutil
from verify import verify

import release as r


def metadata():
    pkg_names = [r.PACKAGE_FOR_PROGRAM[name] for name in r.PROGRAMS]
    names = [*pkg_names, "runtime", "tests-only"]
    edges = [{"pkg": key, "dep_kinds": [{"kind": kind}]}
             for key, kind in [("runtime", None), ("tests-only", "dev")]]
    return {"workspace_members": pkg_names,
            "packages": [{"id": name, "name": name, "version": "1.2.3"} for name in names],
            "resolve": {"nodes": [{"id": key, "deps": edges if key in pkg_names else []}
                                  for key in names]}}


class Release(TestCase):
    def test_release_tag(self):
        with patch.dict(r.PACKAGE, version="1.2.3"):
            r.check_tag("v1.2.3")
            for tag in ["v1.2.4", "v1.2.3-rc.1", "v1.2.3/other", "1.2.3"]:
                with self.assertRaises(ValueError):
                    r.check_tag(tag)

    def test_candidates_are_precise_and_order_before_stable(self):
        with patch.dict(r.PACKAGE, version="2.0.0-rc.1"):
            r.check_tag("v2.0.0-rc.1")
            self.assertEqual(r.native_version("v2.0.0-rc.1"), "2.0.0~rc.1")
            self.assertEqual(r.native_version(r.DRY_TAG, dry_run=True), "2.0.0~rc.1~dryrun")
            for tag in ["v2.0.0", "v2.0.0-rc.2"]:
                with self.assertRaises(ValueError):
                    r.check_tag(tag)
        for version in ["2.0.0-rc.0", "2.0.0-rc.01", "2.0.0-beta.1", "02.0.0",
                        "2.0.0-rc.1+dirty", "2.0.0-dev.0", "2.0.0-rc.2/extra"]:
            with patch.dict(r.PACKAGE, version=version), self.assertRaises(ValueError):
                r.check_tag("v" + version)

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

    def test_release_candidate_assets(self):
        self._assets("2.0.0-rc.1")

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
                expected_pkgs = {r.PACKAGE_FOR_PROGRAM[n] for n in r.PROGRAMS}
                self.assertEqual({c["name"] for c in bom["components"]}, {*expected_pkgs, "runtime"})
                for item in bom["components"]:
                    if item["type"] == "application":
                        prog = r.PROGRAM_FOR_PACKAGE[item["name"]]
                        self.assertEqual(item["hashes"][0]["content"], r.digest(src / prog))
                path = out / r.archive_name(version, target)
                if target == r.WINDOWS:
                    with zipfile.ZipFile(path) as z:
                        for guide in ["SECURITY.md", "MIGRATION.md", "OPERATIONS.md", "GETTING-STARTED.md", "CHANGELOG.md"]:
                            self.assertTrue(z.read(guide))
                        for name in r.PROGRAMS:
                            self.assertEqual(z.read(name + ".exe"), name.encode())
                else:
                    with tarfile.open(path) as tar:
                        for name in r.PROGRAMS:
                            self.assertEqual(tar.getmember(name).mode, 0o755)
                            self.assertEqual(tar.extractfile(name).read(), name.encode())
            with self.assertRaises(ValueError):
                r.assemble(out, version)
            for target in r.NATIVE_PACKAGES:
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
            manifest = (out / "Sylin.Koi.yaml").read_text()
            self.assertIn(win, manifest)
            version_line = next(line for line in manifest.splitlines() if line.startswith("ManifestVersion:"))
            schema = version_line.split()[1]
            self.assertEqual(manifest.splitlines()[0],
                             f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.singleton.{schema}.schema.json")
            for target in r.MACS:
                self.assertIn(r.digest(out / r.archive_name(version, target)), (out / "koi.rb").read_text())
            lines = (out / "CHECKSUMS.txt").read_text().splitlines()
            self.assertEqual(len(lines), len(list(out.iterdir())) - 1)
            for line in lines:
                digest, name = line.split("  ")
                self.assertEqual(digest, r.digest(out / name))

    def test_detached_signature_and_partial_download(self):
        if not shutil.which("ssh-keygen"):
            self.skipTest("OpenSSH client unavailable")
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            key = tmp / "disposable"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
            allowed = tmp / "signers"
            pub = key.with_suffix(".pub").read_text()
            allowed.write_text("koi-release " + pub)
            out = tmp / "release"
            out.mkdir()
            sample = out / "koi.zip"
            sample.write_bytes(b"fixture")
            manifest = out / "CHECKSUMS.txt"
            r.write(manifest, f"{r.digest(sample)}  koi.zip\n{'0'*64}  other.zip\n")
            subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "koi-release-v1",
                            str(manifest)], check=True)
            self.assertEqual(verify(out, allowed), 1)
            with self.assertRaises(ValueError):
                verify(out, sample)
            extra = out / "extra.zip"
            extra.write_bytes(b"fixture")
            with self.assertRaises(ValueError):
                verify(out, allowed)
            extra.unlink()
            sample.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                verify(out, allowed)
            manifest.write_bytes(b"")
            with self.assertRaises(subprocess.CalledProcessError):
                verify(out, allowed)

    def test_signing_hook_syntax(self):
        if Path("/bin/bash").exists():
            subprocess.run(["/bin/bash", "-n", r.TEMPLATES / "sign-macos.sh"], check=True)

    def test_archives_are_bit_for_bit_reproducible_across_paths_mtimes_and_line_endings(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            docs = ["LICENSE-MIT", "LICENSE-APACHE", "README.md", "SECURITY.md",
                    "docs/GETTING-STARTED.md", "docs/MIGRATION.md", "docs/OPERATIONS.md",
                    "CHANGELOG.md"]
            digests = []
            for idx, (mtime, crlf) in enumerate([(1_600_000_000, False), (1_850_000_000, True)]):
                root = base / f"root-{idx}"
                (root / "docs").mkdir(parents=True)
                bins = base / f"bins-{idx}"
                bins.mkdir()
                out = base / f"out-{idx}"
                for rel in docs:
                    text = (r.ROOT / rel).read_bytes().replace(b"\r\n", b"\n")
                    if crlf:
                        text = text.replace(b"\n", b"\r\n")
                    dest = root / rel
                    dest.write_bytes(text)
                    r.os.utime(dest, (mtime, mtime))
                for name in r.PROGRAMS:
                    for suffix in ("", ".exe"):
                        prog = bins / (name + suffix)
                        prog.write_bytes((name + "-binary-bytes\r\n").encode())
                        r.os.utime(prog, (mtime, mtime))
                with patch.dict(r.os.environ, {"SOURCE_DATE_EPOCH": "1766620800"}):
                    r.bundle("x86_64-unknown-linux-musl", bins, metadata(), out, "2.0.0-rc.1", root=root)
                    r.bundle(r.WINDOWS, bins, metadata(), out, "2.0.0-rc.1", root=root)
                digests.append((
                    r.digest(out / r.archive_name("2.0.0-rc.1", "x86_64-unknown-linux-musl")),
                    r.digest(out / r.archive_name("2.0.0-rc.1", r.WINDOWS)),
                ))
            self.assertEqual(digests[0], digests[1])
            with patch.dict(r.os.environ, {"SOURCE_DATE_EPOCH": "invalid"}):
                with self.assertRaises(ValueError):
                    r.resolve_epoch()


if __name__ == "__main__":
    main()
