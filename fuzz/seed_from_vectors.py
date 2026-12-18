"""Seeds the Certmesh fuzz corpus from the published vectors.

Writes the vector frames (document), the vector proofs in the proof target's
input form (proof), the typed words (words) and join strings built from the
vector pin (join_string) into fuzz/corpus/<target>/, named by content hash.
Inputs over 64 KiB are left out. Every key in the vectors is a test value.

Run from the repository root:  python -B fuzz/seed_from_vectors.py
"""

import hashlib
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "docs", "reference", "certmesh-vectors.json")
LIMIT = 64 * 1024


def put(target: str, data: bytes) -> None:
    if len(data) > LIMIT:
        return
    folder = os.path.join(ROOT, "fuzz", "corpus", target)
    os.makedirs(folder, exist_ok=True)
    name = "seed-" + hashlib.sha1(data).hexdigest()
    with open(os.path.join(folder, name), "wb") as fh:
        fh.write(data)


def main() -> None:
    with open(VECTORS, encoding="utf-8") as fh:
        v = json.load(fh)
    frames = {k: bytes.fromhex(x) for k, x in v["frames"].items()}
    for frame in frames.values():
        put("document", frame)
    for case in v["requests"]:
        put("document", bytes.fromhex(case["frame"]))
    # The proof target reads frames, each after a 3-byte big-endian length.
    for case in v["proofs"]:
        data = b"".join(len(frames[n]).to_bytes(3, "big") + frames[n] for n in case["frames"])
        put("proof", data)
    for case in v["words"]:
        put("words", case["text"].encode("utf-8"))
    pin = v["pin"]
    for text in (
        f"koi-join-1:{pin}",
        f"koi-join-1:{pin}/{pin}",
        f"koi-join-1:{pin}+{'77' * 32}@192.0.2.10:5642,[2001:db8::7]:5642",
    ):
        put("join_string", text.encode("ascii"))


if __name__ == "__main__":
    main()
