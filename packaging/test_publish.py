"""Offline regression tests for main-only release and retry policy."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import publish as p


class PublicationTests(unittest.TestCase):
    def test_i686_pin_required(self):
        self.assertTrue(any("i686-unknown-linux-musl" in f for f in p.FILES))

    def test_version_policy(self):
        self.assertLess(p.version_key("v2.4.9"), p.version_key("v2.4.10-rc.1"))
        self.assertLess(p.version_key("v2.4.10-rc.2"), p.version_key("v2.4.10"))
        for tag in ["v1.0.0-dev", "v2", "v01.2.3", "v2.4.10-rc.0", "v1.2.3\nextra"]:
            with self.assertRaises(ValueError):
                p.version_key(tag)

    def test_main_only(self):
        with patch.dict(os.environ, GITHUB_REF="refs/heads/dev"), self.assertRaises(ValueError):
            p.plan()

    def simulate(self, tags, revision="head"):
        def git(*args):
            return {"rev-parse": "head", "tag": tags, "rev-list": revision}[args[1]]

        with (patch.dict(os.environ, GITHUB_REF="refs/heads/main",
                         GITHUB_REPOSITORY=p.REPO, GITHUB_SHA="head"),
              patch.object(p, "command", side_effect=git), patch.object(p.subprocess, "run"),
              patch.object(p, "check_release") as check, patch.object(p, "output") as output):
            p.plan()
            return output.call_args.kwargs, check.called

    def test_new_release_retry_and_unchanged_main(self):
        fresh, checked = self.simulate("")
        self.assertEqual((fresh["native"], fresh["active"], checked), ("true", "true", False))
        retry, checked = self.simulate(p.TAG)
        self.assertEqual((retry["native"], retry["active"], checked), ("false", "true", True))
        old, checked = self.simulate(p.TAG, "older")
        self.assertEqual((old["active"], checked), ("false", False))
        with self.assertRaises(ValueError):
            self.simulate("v999999.0.0")

    def test_missing_duplicate_or_changed_digest(self):
        digest = hashlib.sha256(b"sample").hexdigest()
        assets = {name: "sha256:" + digest for name in p.FILES}
        lines = [f"{digest}  {name}\n" for name in p.FILES]
        self.assertEqual(len(p.verified_pins("".join(lines), assets)), len(assets))
        for case in [lines[:-1], lines + lines, [lines[0].replace(digest, "0"*64)] + lines[1:]]:
            with self.assertRaises((ValueError, KeyError)):
                p.verified_pins("".join(case), assets)

    def test_npm_staging_binds_version_and_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "package.json"
            pkg.write_bytes((p.NPM / pkg.name).read_bytes())
            with (patch.object(p, "NPM", root), patch.object(p, "VERSION", "7.8.9"),
                  patch.object(p, "TAG", "v7.8.9"), patch.object(p, "registry", return_value=None),
                  patch.object(p, "check_release", return_value={"file": "a"*64}),
                  patch.object(p, "output") as output):
                p.npm()
                output.assert_called_once_with(pending="true")
            self.assertEqual(json.loads(pkg.read_text(encoding="utf8"))["version"], "7.8.9")
            pins = json.loads((root / "checksums.json").read_text(encoding="utf8"))
            self.assertEqual(pins["version"], "7.8.9")
            self.assertEqual(pins["archives"], {"file": "a"*64})

    def test_npm_rejects_channel_rollback_on_stale_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "package.json"
            pkg.write_bytes((p.NPM / pkg.name).read_bytes())
            existing = {
                "repository": {"url": f"git+https://github.com/{p.REPO}.git"},
                "versions": {"2.4.0": {}},
                "dist-tags": {"latest": "2.4.0"},
            }
            with (patch.object(p, "NPM", root), patch.object(p, "VERSION", "2.3.0"),
                  patch.object(p, "TAG", "v2.3.0"), patch.object(p, "registry", return_value=existing),
                  patch.object(p, "check_release", return_value={"file": "a"*64})):
                with self.assertRaises(ValueError):
                    p.npm()
            # Already-published older version remains idempotent (skipped cleanly).
            existing["versions"]["2.3.0"] = {}
            with (patch.object(p, "NPM", root), patch.object(p, "VERSION", "2.3.0"),
                  patch.object(p, "TAG", "v2.3.0"), patch.object(p, "registry", return_value=existing),
                  patch.object(p, "check_release", return_value={"file": "a"*64}),
                  patch.object(p, "output") as output):
                p.npm()
                output.assert_called_once_with(pending="false")

    def test_partial_cargo_retry_and_name_collision(self):
        published = {"crate": {"repository": "https://github.com/" + p.REPO},
                     "versions": [{"num": p.VERSION, "yanked": False}]}
        with (patch.object(p.time, "sleep"), patch.object(p, "output") as output,
              patch.object(p, "registry", side_effect=[published] * (len(p.CRATES)-1) + [None])):
            p.cargo()
            output.assert_called_once_with(pending=p.CRATES[-1], new=p.CRATES[-1])
        published["crate"]["repository"] = "https://example.org/other"
        with (patch.object(p.time, "sleep"), patch.object(p, "registry", return_value=published),
              self.assertRaises(ValueError)):
            p.cargo()

    def test_sparse_index_url_and_wait_cargo(self):
        self.assertEqual(
            p.sparse_index_url("koi-wire"),
            "https://index.crates.io/ko/i-/koi-wire",
        )
        self.assertEqual(p.sparse_index_url("s2"), "https://index.crates.io/2/s2")
        self.assertEqual(p.sparse_index_url("foo"), "https://index.crates.io/3/f/foo")
        with (patch.object(p, "VERSION", "2.3.0"), patch.object(p.time, "sleep"),
              patch.object(p, "fetch_text", side_effect=[
                  None,
                  '{"vers":"2.2.0","yanked":false}\n',
                  '{"vers":"2.2.0","yanked":false}\n{"vers":"2.3.0","yanked":false}\n',
              ])):
            p.wait_cargo("koi-wire", attempts=4, delay=0)
        with (patch.object(p, "VERSION", "2.3.0"), patch.object(p.time, "sleep"),
              patch.object(p, "fetch_text", return_value=None)):
            with self.assertRaises(TimeoutError):
                p.wait_cargo("koi-wire", attempts=2, delay=0)


if __name__ == "__main__":
    unittest.main()
