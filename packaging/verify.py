"""Verify an offline Koi release with a separately trusted OpenSSH signers file."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess


def verify(directory, allowed):
    directory = directory.resolve()
    allowed = allowed.resolve(strict=True)
    if allowed.is_relative_to(directory):
        raise ValueError("Keep the trusted signers file outside the downloaded directory")
    manifest = directory / "CHECKSUMS.txt"
    signature = directory / "CHECKSUMS.txt.sig"
    if any(p.is_symlink() or not p.is_file() for p in (manifest, signature)):
        raise ValueError("Expected regular checksum and signature files")
    data = manifest.read_bytes()
    subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed),
                    "-I", "koi-release", "-n", "koi-release-v1", "-s", str(signature)],
                   input=data, check=True)
    expected = {}
    for line in data.decode("ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)", line)
        if not match or match[2].lower() in expected:
            raise ValueError("Invalid or duplicate release asset name")
        expected[match[2].lower()] = (match[2], match[1])
    assets = [p for p in directory.iterdir() if p.name not in (manifest.name, signature.name)]
    if not assets:
        raise ValueError("Supply at least one downloaded asset")
    # Offline users may bring only their own platform's archive.
    for path in assets:
        if path.is_symlink() or not path.is_file():
            raise ValueError("Unexpected asset type")
        with path.open("rb") as f:
            actual = hashlib.file_digest(f, "sha256").hexdigest()
        if expected.get(path.name.lower()) != (path.name, actual):
            raise ValueError(f"Unverified asset: {path.name}")
    return len(assets)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("allowed_signers", type=Path)
    args = parser.parse_args()
    print(f"Verified {verify(args.directory, args.allowed_signers)} release assets")
